#[allow(unused_imports)]
use crate::support;

#[path = "init_contract/mod.rs"]
mod init_contract;

use support::auth_state::{SessionSeed, read_credentials, seed_sessions};
use support::mock_registry::MockRegistry;
use support::{TempProject, lpm_with_registry};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for cc in chars.by_ref() {
                let cb = cc as u32;
                if (0x40..=0x7e).contains(&cb) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn blank_project_dir() -> TempProject {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    std::fs::remove_file(project.path().join("package.json"))
        .expect("failed to remove placeholder package.json");
    project
}

#[tokio::test]
async fn init_without_yes_or_a_terminal_needs_confirmation_and_writes_nothing() {
    let project = blank_project_dir();
    let mock = MockRegistry::start().await;

    for json in [true, false] {
        let mut command = lpm_with_registry(&project, &mock.url());
        command.arg("init");
        if json {
            command.arg("--json");
        }
        let output = command.output().expect("failed to run lpm init");

        assert!(
            !output.status.success(),
            "lpm init must refuse without --yes"
        );
        if json {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let envelope: serde_json::Value = serde_json::from_str(&stdout)
                .unwrap_or_else(|error| panic!("--json must print JSON: {error}\n{stdout}"));
            assert_eq!(envelope["error_code"], "confirmation_required");
            assert_eq!(envelope["error"]["command"], "lpm init");
        } else {
            let stderr = strip_ansi(&String::from_utf8_lossy(&output.stderr));
            assert!(stderr.contains("Confirmation required"), "{stderr}");
            assert!(stderr.contains("create package.json"), "{stderr}");
        }
        assert!(!project.path().join("package.json").exists());
    }
}

#[tokio::test]
async fn init_yes_human_output_uses_slim_success() {
    let project = blank_project_dir();
    let mock = MockRegistry::start().await;
    mock.with_whoami("neo", "neo@example.com").await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--color=always", "init", "-y"])
        .output()
        .expect("failed to run lpm init -y");

    assert!(
        output.status.success(),
        "lpm init -y failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let raw = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = strip_ansi(&raw);
    assert!(
        combined.contains("✓ Wrote package.json"),
        "init should use a slim success line, got:\n{combined}"
    );
    assert!(
        combined.contains("✓ Wrote AGENTS.md"),
        "init should report the AGENTS.md package-manager hint, got:\n{combined}"
    );
    assert!(
        !combined.contains(".gitattributes"),
        "init leaves .gitattributes to the project, got:\n{combined}"
    );
    assert!(
        combined.contains("✓ Done · initialized @lpm.dev/neo.package"),
        "init should show the initialized package name, got:\n{combined}"
    );
    assert!(
        raw.contains("\u{1b}[36m@lpm.dev/neo.package\u{1b}[39m"),
        "init should color the full package name as an identifier, got:\n{raw:?}"
    );
    assert!(
        !combined.contains('│') && !combined.contains('◇'),
        "init output should not use bordered/cliclack glyphs, got:\n{combined}"
    );
}

#[tokio::test]
async fn init_yes_json_uses_profile_username_and_leaves_gitattributes_alone() {
    let project = blank_project_dir();
    let mock = MockRegistry::start().await;
    mock.with_whoami("neo", "neo@example.com").await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["init", "-y", "--json"])
        .output()
        .expect("failed to run lpm init --json");

    assert!(
        output.status.success(),
        "lpm init --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("init --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["target"], serde_json::json!("lpm"));
    assert_eq!(envelope["name"], serde_json::json!("@lpm.dev/neo.package"));
    assert_eq!(envelope["version"], serde_json::json!("1.0.0"));
    assert_eq!(envelope["agents_status"], serde_json::json!("created"));
    assert_eq!(envelope["lpm_json_status"], serde_json::json!("skipped"));
    assert!(envelope.get("gitattributes_ready").is_none());

    insta::assert_json_snapshot!("init_json_envelope_default_owner", envelope, {
        ".path" => "[PACKAGE_JSON]",
        ".agents_path" => "[AGENTS_MD]",
        ".package_manager" => "lpm@[VERSION]",
    });

    let package_json: serde_json::Value = serde_json::from_str(&project.read_file("package.json"))
        .expect("created package.json must be valid JSON");
    assert_eq!(
        package_json["name"],
        serde_json::json!("@lpm.dev/neo.package")
    );
    assert_eq!(
        package_json["packageManager"]
            .as_str()
            .map(|value| value.starts_with("lpm@")),
        Some(true),
        "packageManager should pin lpm"
    );
    assert!(
        project
            .read_file("AGENTS.md")
            .contains("This project uses lpm."),
        "init must write the AGENTS.md lpm hint"
    );
    assert!(
        !project.file_exists("CLAUDE.md"),
        "init must not create provider-specific agent files"
    );
    assert!(
        !project.file_exists(".gitattributes"),
        "init must not create .gitattributes"
    );
}

/// The owner lookup's session refresh takes longer than the lookup's own
/// three seconds and still runs to its end: init names the owner from the
/// refreshed session and keeps the rotated one, so the next command is
/// still signed in.
#[tokio::test]
async fn init_keeps_the_session_its_owner_lookup_refreshes_past_the_lookup_deadline() {
    let project = blank_project_dir();
    let mock = MockRegistry::start().await;
    Mock::given(method("POST"))
        .and(path("/api/cli/refresh"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_secs(4))
                .set_body_json(serde_json::json!({
                    "token": "rotated-access",
                    "refreshToken": "rotated-refresh",
                    "expiresAt": "2099-01-01T00:00:00Z",
                })),
        )
        .expect(1)
        .mount(mock.server())
        .await;
    mock.with_authenticated_whoami("rotated-access", "neo", "neo@example.com")
        .await;
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &mock.url(),
            access_token: Some("expired-access"),
            refresh_token: Some("valid-refresh"),
            session_access_expires_at: Some("2000-01-01T00:00:00Z"),
        }],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["init", "-y", "--json"])
        .output()
        .expect("failed to run lpm init --json");

    assert!(
        output.status.success(),
        "lpm init --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("init --json prints JSON");
    assert_eq!(envelope["name"], serde_json::json!("@lpm.dev/neo.package"));
    let credentials = read_credentials(project.home());
    assert_eq!(
        credentials[format!("refresh:{}", mock.url())],
        serde_json::json!("rotated-refresh"),
        "the rotated session is kept"
    );
}

#[tokio::test]
async fn init_yes_falls_back_to_literal_username_when_whoami_unavailable() {
    let project = blank_project_dir();
    let mock = MockRegistry::start().await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["init", "-y", "--json"])
        .output()
        .expect("failed to run lpm init --json");

    assert!(
        output.status.success(),
        "lpm init --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let package_json: serde_json::Value = serde_json::from_str(&project.read_file("package.json"))
        .expect("created package.json must be valid JSON");
    assert_eq!(
        package_json["name"],
        serde_json::json!("@lpm.dev/username.package"),
        "missing whoami response must fall back to the literal username owner"
    );
}

#[tokio::test]
async fn init_npm_yes_writes_npm_name_publish_config_and_agents_hint() {
    let project = blank_project_dir();
    let mock = MockRegistry::start().await;
    mock.with_whoami_expected("neo", "neo@example.com", 0).await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["init", "--npm", "-y", "--name", "@acme/widget", "--json"])
        .output()
        .expect("failed to run lpm init --npm --json");

    assert!(
        output.status.success(),
        "lpm init --npm --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("init --npm --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["target"], serde_json::json!("npm"));
    assert_eq!(envelope["name"], serde_json::json!("@acme/widget"));
    assert_eq!(envelope["lpm_json_status"], serde_json::json!("created"));
    assert_eq!(envelope["agents_status"], serde_json::json!("created"));

    let package_json: serde_json::Value = serde_json::from_str(&project.read_file("package.json"))
        .expect("created package.json must be valid JSON");
    assert_eq!(package_json["name"], serde_json::json!("@acme/widget"));
    assert_eq!(
        package_json["packageManager"]
            .as_str()
            .map(|value| value.starts_with("lpm@")),
        Some(true),
        "packageManager should pin lpm"
    );

    let lpm_json: serde_json::Value = serde_json::from_str(&project.read_file("lpm.json"))
        .expect("created lpm.json must be valid JSON");
    assert_eq!(
        lpm_json["publish"]["registries"],
        serde_json::json!(["npm"]),
        "npm-target init must make plain `lpm publish` target npm"
    );

    let agents = project.read_file("AGENTS.md");
    assert!(
        agents.contains("Install dependencies with `lpm install`."),
        "AGENTS.md must teach agents to use lpm, got:\n{agents}"
    );
    assert!(
        agents.contains("Use `--json` when you need machine-readable output from lpm commands."),
        "AGENTS.md must teach agents to prefer JSON when parsing lpm output, got:\n{agents}"
    );
    assert!(
        !agents.contains("Keep `lpm.lock`"),
        "AGENTS.md must not imply agents manually sync lockfiles, got:\n{agents}"
    );
}

#[test]
fn init_with_an_owner_for_an_npm_package_is_a_usage_error_that_writes_nothing() {
    let project = blank_project_dir();

    let output = support::lpm(&project)
        .args(["init", "--npm", "-y", "--owner", "acme", "--json"])
        .output()
        .expect("failed to run lpm init --npm --owner --json");

    assert_eq!(output.status.code(), Some(2));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "usage", "{envelope}");
    assert_eq!(envelope["kind"], "argument_conflict", "{envelope}");
    assert!(!project.file_exists("package.json"));
}

#[tokio::test]
async fn init_lpm_yes_honors_owner_and_package_name_flags() {
    let project = blank_project_dir();
    let mock = MockRegistry::start().await;

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "init",
            "--lpm",
            "-y",
            "--owner",
            "acme",
            "--name",
            "design-system",
            "--json",
        ])
        .output()
        .expect("failed to run lpm init --lpm --json");

    assert!(
        output.status.success(),
        "lpm init --lpm --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let package_json: serde_json::Value = serde_json::from_str(&project.read_file("package.json"))
        .expect("created package.json must be valid JSON");
    assert_eq!(
        package_json["name"],
        serde_json::json!("@lpm.dev/acme.design-system")
    );
    assert!(
        !project.file_exists("lpm.json"),
        "lpm-target init should not need publish config"
    );
}

#[tokio::test]
async fn init_npm_no_agents_leaves_agents_file_absent() {
    let project = blank_project_dir();
    let mock = MockRegistry::start().await;

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "init",
            "--npm",
            "-y",
            "--name",
            "plain-package",
            "--no-agents",
        ])
        .output()
        .expect("failed to run lpm init --npm --no-agents");

    assert!(
        output.status.success(),
        "lpm init --npm --no-agents failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(
        !project.file_exists("AGENTS.md"),
        "--no-agents must not write AGENTS.md"
    );
}

#[tokio::test]
async fn init_appends_agents_hint_without_removing_existing_agent_guidance() {
    let project = blank_project_dir();
    let mock = MockRegistry::start().await;
    project.write_file("AGENTS.md", "# Local Rules\n\n- Keep this sentence.\n");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["init", "--npm", "-y", "--name", "widget"])
        .output()
        .expect("failed to run lpm init with existing AGENTS.md");

    assert!(
        output.status.success(),
        "lpm init failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let agents = project.read_file("AGENTS.md");
    assert!(
        agents.contains("- Keep this sentence."),
        "existing AGENTS.md content must be preserved, got:\n{agents}"
    );
    assert!(
        agents.contains("This project uses lpm."),
        "AGENTS.md must receive the lpm managed block, got:\n{agents}"
    );
    assert_eq!(
        agents.matches("This project uses lpm.").count(),
        1,
        "AGENTS.md must not duplicate the lpm block"
    );
}

#[tokio::test]
async fn init_from_shadcn_generates_lpm_config_preserves_existing_package_json_enforces_force_and_matches_json_snapshot()
 {
    let project = blank_project_dir();
    let mock = MockRegistry::start().await;

    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./*"]}}}"#,
    );
    project.write_file(
        "registry/new-york/lib/utils.ts",
        "export const cn = (...parts: string[]) => parts.join(' ');\n",
    );
    project.write_file(
        "registry/new-york/ui/button.tsx",
        "import { cn } from '@/registry/new-york/lib/utils';\nexport const Button = () => cn('btn');\n",
    );
    project.write_file(
        "registry.json",
        r#"{
  "name": "Acme UI",
  "items": [
    {
      "name": "brand-theme",
      "type": "registry:theme",
      "files": []
    },
    {
      "name": "utils",
      "type": "registry:lib",
      "dependencies": ["clsx"],
      "files": [
        { "path": "registry/new-york/lib/utils.ts", "type": "registry:lib" }
      ]
    },
    {
      "name": "button",
      "title": "Button",
      "type": "registry:ui",
      "dependencies": ["@radix-ui/react-slot@^1.1.0"],
      "devDependencies": ["vitest"],
      "registryDependencies": ["utils"],
      "files": [
        { "path": "registry/new-york/ui/button.tsx", "type": "registry:ui" },
        { "path": "registry/new-york/lib/utils.ts", "type": "registry:lib" }
      ]
    }
  ]
}
"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "init",
            "--from-shadcn",
            "--yes",
            "--owner",
            "acme",
            "--no-agents",
            "--json",
        ])
        .output()
        .expect("failed to run lpm init --from-shadcn --json");

    assert!(
        output.status.success(),
        "lpm init --from-shadcn failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let mut envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout must be valid JSON");
    assert_eq!(envelope["success"], true);
    assert_eq!(envelope["mode"], "from_shadcn");
    assert_eq!(envelope["lpm_config_status"], "created");
    assert_eq!(envelope["package_json_status"], "created");
    assert_eq!(envelope["items_imported"], 2);
    assert_eq!(envelope["items_skipped"], 1);
    assert_eq!(envelope["file_rules_generated"], 2);

    let root_str = project.path().display().to_string();
    let canon_str = std::fs::canonicalize(project.path())
        .map_or_else(|_| root_str.clone(), |p| p.display().to_string());
    for key in ["source_registry", "lpm_config_path", "package_json_path"] {
        if let Some(s) = envelope[key].as_str() {
            let normalized = s
                .replace(&canon_str, "<PROJECT>")
                .replace(&root_str, "<PROJECT>")
                .replace('\\', "/");
            envelope[key] = serde_json::Value::String(normalized);
        }
    }
    insta::assert_json_snapshot!(envelope);

    let package_json: serde_json::Value = serde_json::from_str(&project.read_file("package.json"))
        .expect("created package.json must be valid JSON");
    assert_eq!(package_json["name"], "@lpm.dev/acme.acme-ui");
    assert_eq!(
        package_json["files"],
        serde_json::json!([
            "lpm.config.json",
            "registry/new-york/lib/utils.ts",
            "registry/new-york/ui/button.tsx"
        ])
    );

    let lpm_config: serde_json::Value = serde_json::from_str(&project.read_file("lpm.config.json"))
        .expect("created lpm.config.json must be valid JSON");
    assert_eq!(lpm_config["type"], "source");
    assert_eq!(lpm_config["ecosystem"], "js");
    assert_eq!(lpm_config["importAlias"], "@/");
    assert_eq!(lpm_config["files"].as_array().unwrap().len(), 2);

    let refused = lpm_with_registry(&project, &mock.url())
        .args(["init", "--from-shadcn", "--yes", "--no-agents", "--json"])
        .output()
        .expect("failed to re-run lpm init --from-shadcn without --force");
    assert!(
        !refused.status.success(),
        "re-running without --force must fail"
    );

    std::fs::write(project.path().join("lpm.config.json"), [0xff, 0xfe, 0x00]).unwrap();
    let custom_pkg = r#"{"name":"@lpm.dev/acme.custom-existing","version":"2.3.4"}"#;
    project.write_file("package.json", custom_pkg);
    let updated = lpm_with_registry(&project, &mock.url())
        .args([
            "init",
            "--from-shadcn",
            "--force",
            "--yes",
            "--no-agents",
            "--json",
        ])
        .output()
        .expect("failed to re-run lpm init --from-shadcn --force");
    assert!(
        updated.status.success(),
        "re-running with --force failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&updated.stdout),
        String::from_utf8_lossy(&updated.stderr),
    );
    let updated_json: serde_json::Value = serde_json::from_slice(&updated.stdout).unwrap();
    assert_eq!(updated_json["lpm_config_status"], "updated");
    assert_eq!(updated_json["package_json_status"], "unchanged");
    assert_eq!(project.read_file("package.json"), custom_pkg);
}
