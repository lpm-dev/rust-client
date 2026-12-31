use super::orchestrator::lpm_package_url;
use super::output::{
    format_dry_run_files_value, format_lpm_publication_notice,
    format_multi_publish_partial_summary, format_multi_publish_success_summary,
    format_publish_retry_detail, format_single_publish_success_summary,
    format_swift_preparation_hint, format_swift_release_rejection_details,
    format_swift_republish_detail, publish_check_json, publish_result_json,
};
use super::prepare::{
    MAX_PUBLISH_TARBALL_BYTES, configured_publish_targets, prepare_publish_project_from_manifest,
    read_publish_manifest, validate_publish_tarball_size,
};
use super::secret_scan::{SecretScanLine, format_secret_scan_human, secret_scan_json};
use super::skills::compute_published_skills_digest;
use super::swift::extract_swift_metadata;
use super::target::{deduplicate_targets, resolve_targets, validate_custom_publish_registry_url};
use super::types::{
    LpmPublicationStatus, PublicationFailure, PublicationSnapshot, PublicationWaitResult,
    PublishResult, PublishTarget,
};
use super::version_data::integrity_to_sha512_hex;
use crate::commands::publish_common;
use crate::commands::skills::author;
use lpm_runner::lpm_json;
use lpm_security::behavioral::secrets::{SecretMatch, SecretScanResult};

#[test]
fn secret_scan_human_renderer_uses_slim_lines_with_expected_content() {
    let scan = SecretScanResult {
        matches: vec![SecretMatch {
            pattern_name: "stripe_live_secret".to_string(),
            description: "Stripe live secret key".to_string(),
            file_path: None,
            line: 7,
            severity: "critical".to_string(),
        }],
        files_scanned: 1,
        limit_exceeded: None,
        incomplete_reason: None,
    };

    let lines = format_secret_scan_human(&scan);
    let joined = lines
        .iter()
        .map(|line| match line {
            SecretScanLine::Warn(message)
            | SecretScanLine::Failed(message)
            | SecretScanLine::Detail(message) => message.as_ref(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    let joined = console::strip_ansi_codes(&joined).into_owned();

    assert!(
        matches!(lines.first(), Some(SecretScanLine::Warn(_))),
        "secret scan headline should render as an install_ui warning"
    );
    assert!(
        matches!(lines.get(2), Some(SecretScanLine::Failed(_))),
        "blocking result should render as an install_ui failure"
    );
    assert!(
        joined.contains("Secret scan found 1 potential leak")
            && joined.contains("critical:7  stripe_live_secret")
            && joined.contains("Publish blocked. Remove secrets before publishing.")
            && joined.contains("use --allow-secrets"),
        "secret scan slim output missing expected detail:\n{joined}"
    );
}

#[test]
fn secret_scan_json_envelope_preserves_machine_fields() {
    let scan = SecretScanResult {
        matches: vec![SecretMatch {
            pattern_name: "github_pat".to_string(),
            description: "GitHub personal access token".to_string(),
            file_path: Some("src/config.js".to_string()),
            line: 3,
            severity: "critical".to_string(),
        }],
        files_scanned: 1,
        limit_exceeded: None,
        incomplete_reason: None,
    };

    let json = secret_scan_json(&scan);

    assert_eq!(json["error"], "secret_scan_failed");
    assert_eq!(json["matches"][0]["pattern"], "github_pat");
    assert_eq!(json["matches"][0]["path"], "src/config.js");
    assert_eq!(json["matches"][0]["line"], 3);
    assert!(json["matches"][0].get("matchedText").is_none());
    assert_eq!(
        json["hint"],
        "Add a scoped entry in package.json under `lpm.secretScanAllow`: `{\"lpm\":{\"secretScanAllow\":[{\"path\":\"<file>\",\"pattern\":\"<pattern>\"}]}}`, or use --allow-secrets to bypass (not recommended)"
    );
}

#[cfg(unix)]
#[test]
fn read_publish_manifest_rejects_a_linked_package_json() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    std::fs::create_dir(&project).unwrap();
    let external_manifest = dir.path().join("external-package.json");
    std::fs::write(
        &external_manifest,
        r#"{"name":"external","version":"1.0.0"}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink(&external_manifest, project.join("package.json")).unwrap();

    let error = read_publish_manifest(&project)
        .err()
        .expect("linked package.json must not be accepted")
        .to_string();

    assert!(error.contains("unsafe"), "{error}");
}

#[cfg(unix)]
#[test]
fn publish_preparation_rejects_a_project_root_replaced_after_manifest_validation() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let displaced_project = dir.path().join("displaced-project");
    let replacement = dir.path().join("replacement");
    std::fs::create_dir(&project).unwrap();
    std::fs::create_dir(&replacement).unwrap();
    std::fs::write(
        project.join("package.json"),
        r#"{"name":"validated","version":"1.0.0","files":["index.js"]}"#,
    )
    .unwrap();
    std::fs::write(project.join("index.js"), "validated content").unwrap();
    std::fs::write(
        replacement.join("package.json"),
        r#"{"name":"replacement","version":"9.9.9","files":["index.js"]}"#,
    )
    .unwrap();
    std::fs::write(replacement.join("index.js"), "replacement secret").unwrap();

    let manifest = read_publish_manifest(&project).unwrap();
    std::fs::rename(&project, &displaced_project).unwrap();
    std::os::unix::fs::symlink(&replacement, &project).unwrap();

    let error = prepare_publish_project_from_manifest(manifest, None, &[], false)
        .err()
        .expect("replaced project root must be rejected")
        .to_string();

    assert!(error.contains("changed while preparing"), "{error}");
}

#[test]
fn release_publish_intent_rejects_a_replaced_member_with_identical_manifests() {
    let root = tempfile::tempdir().unwrap();
    let workspace_root = root.path().join("workspace");
    let member = workspace_root.join("packages/member");
    let replacement = root.path().join("replacement");
    let displaced = workspace_root.join("packages/displaced");
    std::fs::create_dir_all(&member).unwrap();
    std::fs::create_dir_all(&replacement).unwrap();
    std::fs::write(
        workspace_root.join("package.json"),
        r#"{"name":"workspace","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    let manifest = r#"{"name":"publisher","version":"1.0.0","files":["index.js"]}"#;
    for directory in [&member, &replacement] {
        std::fs::write(directory.join("package.json"), manifest).unwrap();
    }
    std::fs::write(member.join("index.js"), "selected generation").unwrap();
    std::fs::write(replacement.join("index.js"), "replacement generation").unwrap();
    let workspace = lpm_workspace::discover_workspace(&member)
        .unwrap()
        .expect("workspace must be discovered");
    let intent = super::orchestrator::plan_publish_intent(
        &member, &workspace, true, false, false, false, None,
    )
    .unwrap();

    std::fs::rename(&member, &displaced).unwrap();
    std::fs::rename(&replacement, &member).unwrap();
    let replacement_manifest = read_publish_manifest(&member).unwrap();
    let error = super::orchestrator::validate_publish_intent(
        &member,
        &replacement_manifest,
        &workspace,
        &intent,
        true,
        false,
        false,
        false,
        None,
        false,
    )
    .expect_err("directory identity replacement must invalidate the release publish intent")
    .to_string();

    assert!(
        error.contains("changed after release publish preflight"),
        "{error}"
    );
}

fn authored_skill(name: &str) -> String {
    format!(
        "---\nname: {name}\ndescription: Complete package usage guidance\n---\n# Usage\n\n{}",
        "Use this package through its documented public API. This guidance includes enough detail for an agent to follow the supported workflow safely."
    )
}

fn tarball_entries(data: &[u8]) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    use std::io::Read;

    let decoder = flate2::read::GzDecoder::new(data);
    let mut archive = tar::Archive::new(decoder);
    let mut entries = std::collections::BTreeMap::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().into_owned();
        let mut content = Vec::new();
        entry.read_to_end(&mut content).unwrap();
        entries.insert(path, content);
    }
    entries
}

#[test]
fn lpm_publish_archives_only_the_validated_authored_skill_set() {
    let project = tempfile::tempdir().unwrap();
    let skills = project.path().join("lpm-skills");
    std::fs::create_dir_all(&skills).unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"@lpm.dev/owner.package","version":"1.0.0","files":["lpm-skills"]}"#,
    )
    .unwrap();
    std::fs::write(skills.join("safe.md"), authored_skill("safe")).unwrap();
    let manifest = read_publish_manifest(project.path()).unwrap();
    let validation =
        author::validate_publish_directory(&manifest.package_json_parent, project.path()).unwrap();
    assert!(validation.is_valid());
    std::fs::write(skills.join("late.md"), "not validated").unwrap();
    std::fs::write(skills.join("private.txt"), "private notes").unwrap();
    std::fs::create_dir(skills.join("nested")).unwrap();
    std::fs::write(skills.join("nested/private.md"), "private nested notes").unwrap();

    let prepared =
        prepare_publish_project_from_manifest(manifest, None, &validation.validated_files, false)
            .unwrap();
    let skill_paths = prepared
        .tarball_files
        .iter()
        .filter(|file| file.path.starts_with("lpm-skills/"))
        .map(|file| file.path.as_str())
        .collect::<Vec<_>>();

    assert_eq!(skill_paths, vec!["lpm-skills/safe.md"]);
}

#[test]
fn validated_skills_ship_without_a_files_entry_or_a_manifest_change() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path();
    let original = r#"{
  "name": "@lpm.dev/owner.package",
  "version": "1.0.0",
  "files": ["index.js"]
}
"#;
    std::fs::write(project.join("package.json"), original).unwrap();
    std::fs::write(project.join("index.js"), "module.exports = {}").unwrap();
    std::fs::create_dir_all(project.join("lpm-skills")).unwrap();
    std::fs::write(project.join("lpm-skills/usage.md"), authored_skill("usage")).unwrap();

    let manifest = read_publish_manifest(project).unwrap();
    let validation =
        author::validate_publish_directory(&manifest.package_json_parent, project).unwrap();
    let prepared =
        prepare_publish_project_from_manifest(manifest, None, &validation.validated_files, true)
            .unwrap();

    assert_eq!(
        std::fs::read_to_string(project.join("package.json")).unwrap(),
        original
    );
    let entries = tarball_entries(&prepared.tarball_data);
    assert_eq!(
        entries
            .get(std::path::Path::new("package/lpm-skills/usage.md"))
            .map(Vec::as_slice),
        Some(authored_skill("usage").as_bytes())
    );
    let packed_manifest: serde_json::Value = serde_json::from_slice(
        entries
            .get(std::path::Path::new("package/package.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(packed_manifest["files"], serde_json::json!(["index.js"]));
}

#[test]
fn installed_skills_and_skills_left_in_lpm_state_never_ship() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path();
    std::fs::write(
        project.join("package.json"),
        r#"{"name":"@lpm.dev/owner.package","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(project.join("index.js"), "module.exports = {}").unwrap();
    std::fs::create_dir_all(project.join(".lpm/skills/owner.dependency")).unwrap();
    std::fs::write(
        project.join(".lpm/skills/owner.dependency/usage.md"),
        authored_skill("usage"),
    )
    .unwrap();

    let manifest = read_publish_manifest(project).unwrap();
    let prepared = prepare_publish_project_from_manifest(manifest, None, &[], false).unwrap();

    assert!(
        prepared
            .tarball_files
            .iter()
            .all(|file| !file.path.contains("skills")),
        "{:?}",
        prepared.tarball_files
    );
}

#[test]
fn skills_digest_deterministic() {
    let dir = tempfile::tempdir().unwrap();
    let skills_dir = dir.path().join("lpm-skills");
    std::fs::create_dir_all(&skills_dir).unwrap();
    std::fs::write(skills_dir.join("a.md"), authored_skill("alpha")).unwrap();
    std::fs::write(skills_dir.join("b.md"), authored_skill("beta")).unwrap();

    let d1 = author::compute_digest(dir.path()).unwrap();
    let d2 = author::compute_digest(dir.path()).unwrap();
    assert_eq!(d1, d2, "same content must produce same digest");

    std::fs::write(
        skills_dir.join("b.md"),
        authored_skill("beta") + " with more guidance",
    )
    .unwrap();
    let d3 = author::compute_digest(dir.path()).unwrap();
    assert_ne!(d1, d3, "different content must produce different digest");
}

#[test]
fn local_and_published_skill_digests_use_frontmatter_names() {
    let dir = tempfile::tempdir().unwrap();
    let skills_dir = dir.path().join("lpm-skills");
    std::fs::create_dir_all(&skills_dir).unwrap();
    let raw_content = authored_skill("usage");
    std::fs::write(skills_dir.join("guide.md"), &raw_content).unwrap();
    let published = vec![lpm_registry::Skill {
        name: "usage".into(),
        description: Some("Complete package usage guidance".into()),
        version: None,
        globs: Vec::new(),
        content: None,
        raw_content: Some(raw_content.clone()),
        size_bytes: Some(raw_content.len() as u64),
        warning: None,
    }];

    assert_eq!(
        author::compute_digest(dir.path()).unwrap(),
        compute_published_skills_digest(&published)
    );
}

#[test]
fn resolve_targets_cli_flags_override() {
    // --npm only
    let targets = resolve_targets(true, false, false, false, None, None).unwrap();
    assert_eq!(targets, vec![PublishTarget::Npm]);

    // --lpm only
    let targets = resolve_targets(false, true, false, false, None, None).unwrap();
    assert_eq!(targets, vec![PublishTarget::Lpm]);

    // --npm --lpm
    let targets = resolve_targets(true, true, false, false, None, None).unwrap();
    assert_eq!(targets, vec![PublishTarget::Lpm, PublishTarget::Npm]);

    // --github
    let targets = resolve_targets(false, false, true, false, None, None).unwrap();
    assert_eq!(targets, vec![PublishTarget::GitHub]);

    // --registry <url>
    let targets = resolve_targets(
        false,
        false,
        false,
        false,
        Some("https://npm.corp.com"),
        None,
    )
    .unwrap();
    assert_eq!(
        targets,
        vec![PublishTarget::Custom("https://npm.corp.com".into())]
    );
}

#[test]
fn custom_publish_registry_rejects_embedded_credentials() {
    let error = validate_custom_publish_registry_url(
        "https://publish-user:publish-password@example.com/registry",
        "--publish-registry",
    )
    .expect_err("userinfo must not be accepted in a publish URL");

    let message = error.to_string();
    assert!(!message.contains("publish-user"));
    assert!(!message.contains("publish-password"));
}

#[test]
fn custom_publish_registry_rejects_query_and_fragment_components() {
    for url in [
        "https://registry.example.test/npm?token=secret",
        "https://registry.example.test/npm#secret",
    ] {
        let error = validate_custom_publish_registry_url(url, "publish.registries")
            .expect_err("query and fragment components must be rejected");
        assert!(!error.to_string().contains("secret"), "{url}");
    }
}

#[test]
fn resolve_targets_from_config() {
    let config = lpm_json::PublishConfig {
        registries: vec!["npm".into(), "lpm".into()],
        lpm: None,
        npm: None,
        github: None,
        gitlab: None,
    };
    let targets = resolve_targets(false, false, false, false, None, Some(&config)).unwrap();
    assert_eq!(targets, vec![PublishTarget::Npm, PublishTarget::Lpm]);
}

#[test]
fn resolve_targets_default_lpm() {
    let targets = resolve_targets(false, false, false, false, None, None).unwrap();
    assert_eq!(targets, vec![PublishTarget::Lpm]);
}

#[test]
fn resolve_targets_cli_overrides_config() {
    let config = lpm_json::PublishConfig {
        registries: vec!["lpm".into()],
        lpm: None,
        npm: None,
        github: None,
        gitlab: None,
    };
    // CLI --npm should ignore config
    let targets = resolve_targets(true, false, false, false, None, Some(&config)).unwrap();
    assert_eq!(targets, vec![PublishTarget::Npm]);
}

#[test]
fn resolve_targets_config_with_custom_url() {
    let config = lpm_json::PublishConfig {
        registries: vec!["lpm".into(), "https://npm.corp.com".into()],
        lpm: None,
        npm: None,
        github: None,
        gitlab: None,
    };
    let targets = resolve_targets(false, false, false, false, None, Some(&config)).unwrap();
    assert_eq!(
        targets,
        vec![
            PublishTarget::Lpm,
            PublishTarget::Custom("https://npm.corp.com".into()),
        ]
    );
}

#[test]
fn resolve_targets_rejects_unknown_entries() {
    let config = lpm_json::PublishConfig {
        registries: vec!["nmm".into(), "typo".into()],
        lpm: None,
        npm: None,
        github: None,
        gitlab: None,
    };
    let result = resolve_targets(false, false, false, false, None, Some(&config));
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("unknown publish registries"));
    assert!(err.contains("publish.registries[0]"), "{err}");
    assert!(err.contains("publish.registries[1]"), "{err}");
}

#[test]
fn unknown_publish_registries_leave_credential_shaped_entries_out_of_the_error() {
    let config = lpm_json::PublishConfig {
        registries: vec![
            "npm".into(),
            "nmm".into(),
            "//registry.corp.test/:_authToken=publish-entry-token".into(),
            "registry.corp.test/?token=publish-entry-query".into(),
            "npm_publishentrybaretoken".into(),
            "shortentrytoken9".into(),
        ],
        lpm: None,
        npm: None,
        github: None,
        gitlab: None,
    };

    let error = resolve_targets(false, false, false, false, None, Some(&config)).unwrap_err();

    let message = error.to_string();
    for entry in [
        "nmm",
        "publish-entry-token",
        "publish-entry-query",
        "publishentrybaretoken",
        "shortentrytoken9",
    ] {
        assert!(!message.contains(entry), "{message}");
    }
    assert!(
        message.contains(
            "publish.registries[1], publish.registries[2], publish.registries[3], publish.registries[4], publish.registries[5]"
        ),
        "{message}"
    );
    assert_eq!(error.error_code(), "publish");
}

#[test]
fn resolve_targets_rejects_http_urls() {
    let config = lpm_json::PublishConfig {
        registries: vec!["http://insecure.com".into()],
        lpm: None,
        npm: None,
        github: None,
        gitlab: None,
    };
    let result = resolve_targets(false, false, false, false, None, Some(&config));
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("HTTPS"));
}

#[test]
fn resolve_targets_rejects_http_cli_registry_url() {
    let result = resolve_targets(
        false,
        false,
        false,
        false,
        Some("http://insecure.com"),
        None,
    );
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("HTTPS"));
}

#[test]
fn resolve_targets_accepts_ipv6_loopback_http_registry_urls() {
    let targets = resolve_targets(false, false, false, false, Some("http://[::1]:4873"), None)
        .expect("IPv6 loopback registries must be available for local publishing");

    assert_eq!(
        targets,
        vec![PublishTarget::Custom("http://[::1]:4873".into())]
    );
}

#[test]
fn resolve_targets_deduplicates() {
    let config = lpm_json::PublishConfig {
        registries: vec!["npm".into(), "npm".into(), "lpm".into()],
        lpm: None,
        npm: None,
        github: None,
        gitlab: None,
    };
    let targets = resolve_targets(false, false, false, false, None, Some(&config)).unwrap();
    assert_eq!(targets, vec![PublishTarget::Npm, PublishTarget::Lpm]);
}

#[test]
fn publish_result_display() {
    assert_eq!(PublishTarget::Lpm.display_name(), "LPM");
    assert_eq!(PublishTarget::Npm.display_name(), "npm");
    assert_eq!(PublishTarget::GitHub.display_name(), "GitHub Packages");
    assert_eq!(
        PublishTarget::Custom("https://x.com".into()).key(),
        "https://x.com"
    );
    assert_eq!(PublishTarget::Npm.retry_flag(), "--npm");
    assert_eq!(PublishTarget::GitHub.retry_flag(), "--github");
}

#[test]
fn dry_run_files_value_uses_slim_value_roles() {
    assert_eq!(
        console::strip_ansi_codes(&format_dry_run_files_value(3, 2048)).into_owned(),
        "3 files (2 KiB)"
    );
}

#[test]
fn publish_retry_detail_uses_slim_detail_shape() {
    assert_eq!(
        console::strip_ansi_codes(&format_publish_retry_detail(&PublishTarget::Npm)).into_owned(),
        "  Retry: lpm publish --npm"
    );
}

#[test]
fn custom_publish_retry_detail_does_not_expose_registry_path() {
    let detail = console::strip_ansi_codes(&format_publish_retry_detail(&PublishTarget::Custom(
        "https://packages.example.test/npm/private-path".into(),
    )))
    .into_owned();

    assert!(detail.contains("--publish-registry"));
    assert!(!detail.contains("private-path"), "{detail}");
}

#[test]
fn publish_check_json_lists_the_tarball_files() {
    let files = [
        publish_common::TarballFile {
            path: "package.json".into(),
            size: 120,
        },
        publish_common::TarballFile {
            path: "lpm-skills/usage.md".into(),
            size: 900,
        },
    ];

    let json = publish_check_json(
        None,
        &[],
        &std::collections::HashMap::new(),
        &std::collections::HashMap::new(),
        &files,
        &[],
    );

    assert_eq!(json["files"], 2);
    assert_eq!(
        json["tarball_files"],
        serde_json::json!([
            {"path": "package.json", "size": 120},
            {"path": "lpm-skills/usage.md", "size": 900},
        ])
    );
}

#[test]
fn custom_publish_check_json_exposes_only_registry_origin() {
    let target = PublishTarget::Custom("https://packages.example.test/npm/private-path".into());
    let target_names =
        std::collections::HashMap::from([(target.key(), "custom-package".to_string())]);

    let json = publish_check_json(
        None,
        &[target],
        &target_names,
        &std::collections::HashMap::new(),
        &[],
        &[],
    );

    assert_eq!(
        json["targets"][0]["registry"],
        serde_json::json!("https://packages.example.test")
    );
    assert_eq!(
        json["targets"][0]["name"],
        serde_json::json!("custom-package")
    );
}

#[test]
fn publish_tarball_size_accepts_the_500_mib_boundary() {
    assert!(validate_publish_tarball_size(MAX_PUBLISH_TARBALL_BYTES).is_ok());
}

#[test]
fn publish_tarball_size_states_one_byte_over_as_past_the_limit() {
    let error = validate_publish_tarball_size(MAX_PUBLISH_TARBALL_BYTES + 1).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("tarball too large: 500.01 MiB (max 500 MiB)"),
        "unexpected tarball limit error: {error}"
    );
}

#[test]
fn publish_file_count_for_the_lpm_registry_is_its_20000_file_limit() {
    assert!(super::prepare::validate_lpm_registry_file_count(20_000).is_ok());

    let error = super::prepare::validate_lpm_registry_file_count(20_001).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("tarball has too many files for the LPM registry: 20001 (max 20000)"),
        "unexpected file count error: {error}"
    );
}

#[test]
fn publish_tarball_size_for_the_lpm_registry_is_its_250_mib_limit() {
    let limit = crate::commands::publish_common::MAX_LPM_REGISTRY_TARBALL_BYTES as usize;
    assert!(super::prepare::validate_lpm_registry_tarball_size(limit).is_ok());

    let error = super::prepare::validate_lpm_registry_tarball_size(limit + 1).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("tarball too large for the LPM registry: 250.01 MiB (max 250 MiB)"),
        "unexpected tarball limit error: {error}"
    );
}

#[test]
fn publish_request_size_for_the_lpm_registry_is_its_100_mib_limit() {
    let limit = crate::commands::publish_common::MAX_LPM_REGISTRY_BODY_BYTES;
    assert!(super::prepare::validate_lpm_registry_body_size(limit, 0).is_ok());

    let error = super::prepare::validate_lpm_registry_body_size(limit + 1, 0).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("publish request too large for the LPM registry: 100.01 MiB (max 100 MiB)"),
        "unexpected request limit error: {error}"
    );
}

#[test]
fn lpm_package_url_preserves_the_canonical_dotted_name() {
    assert_eq!(
        lpm_package_url("https://lpm.dev", "@lpm.dev/acme.widget").as_deref(),
        Some("https://lpm.dev/acme.widget")
    );
}

#[test]
fn lpm_package_url_rejects_malformed_names_without_panicking() {
    assert_eq!(lpm_package_url("https://lpm.dev", "@lpm.dev/"), None);
}

#[test]
fn pending_review_is_exposed_in_lpm_publish_result_json() {
    let publication_status = LpmPublicationStatus::from_registry_response(&serde_json::json!({
        "publicationStatus": "pending_review"
    }));
    let result = PublishResult {
        warnings: Vec::new(),
        target: "lpm".into(),
        success: true,
        error: None,
        auth: None,
        publication_status,
        current_latest_version: Some("1.1.0".to_string()),
        publication_wait: None,
        duration: std::time::Duration::ZERO,
    };

    let json = publish_result_json(&result);

    assert_eq!(json["publication_status"], "pending_review");
    assert_eq!(json["current_latest_version"], "1.1.0");
    assert_eq!(json["success"], true);
}

#[test]
fn missing_publication_status_remains_absent_from_lpm_publish_result_json() {
    let publication_status =
        LpmPublicationStatus::from_registry_response(&serde_json::json!({ "success": true }));
    let result = PublishResult {
        warnings: Vec::new(),
        target: "lpm".into(),
        success: true,
        error: None,
        auth: None,
        publication_status,
        current_latest_version: None,
        publication_wait: None,
        duration: std::time::Duration::ZERO,
    };

    let json = publish_result_json(&result);

    assert!(json.get("publication_status").is_none());
}

#[test]
fn rejected_quarantined_and_unpublished_statuses_are_terminal_rejections() {
    for status in [
        LpmPublicationStatus::Rejected,
        LpmPublicationStatus::Quarantined,
        LpmPublicationStatus::Unpublished,
    ] {
        assert!(status.is_terminal_rejection(), "{}", status.as_str());
    }
}

#[test]
fn pending_and_unknown_publication_statuses_are_not_terminal_rejections() {
    for status in [
        LpmPublicationStatus::Active,
        LpmPublicationStatus::PendingReview,
        LpmPublicationStatus::Processing,
        LpmPublicationStatus::ManualReview,
        LpmPublicationStatus::Other("future_status".to_string()),
    ] {
        assert!(!status.is_terminal_rejection(), "{}", status.as_str());
    }
}

#[test]
fn unrelated_publish_result_does_not_gain_lpm_publication_status() {
    let result = PublishResult {
        warnings: Vec::new(),
        target: "npm".into(),
        success: true,
        error: None,
        auth: Some("token"),
        publication_status: None,
        current_latest_version: None,
        publication_wait: None,
        duration: std::time::Duration::ZERO,
    };

    let json = publish_result_json(&result);

    assert!(json.get("publication_status").is_none());
}

#[test]
fn pending_review_human_notice_says_upload_succeeded_and_review_is_pending() {
    let notice = format_lpm_publication_notice(&LpmPublicationStatus::PendingReview).unwrap();
    let notice = console::strip_ansi_codes(&notice).into_owned();

    assert_eq!(
        notice,
        "Upload succeeded. The public version is awaiting LPM.dev Registry publication review."
    );
}

#[test]
fn pending_review_single_target_summary_does_not_claim_publication() {
    let summary = format_single_publish_success_summary(
        "@lpm.dev/acme.widget",
        "1.0.0",
        "10ms",
        Some(&LpmPublicationStatus::PendingReview),
    );
    let summary = console::strip_ansi_codes(&summary).into_owned();

    assert_eq!(
        summary,
        "Done · uploaded @lpm.dev/acme.widget@1.0.0 in 10ms; awaiting LPM.dev Registry publication review"
    );
}

#[test]
fn pending_review_multi_target_summary_does_not_claim_full_publication() {
    let summary =
        format_multi_publish_success_summary(2, "10ms", Some(&LpmPublicationStatus::PendingReview));
    let summary = console::strip_ansi_codes(&summary).into_owned();

    assert_eq!(
        summary,
        "Done · completed 2 registry uploads in 10ms; LPM.dev Registry publication review pending"
    );
}

#[test]
fn processing_messages_say_the_version_is_not_available_yet_without_claiming_review() {
    let status = LpmPublicationStatus::Processing;
    let plain =
        |line: crate::install_ui::TerminalLine| console::strip_ansi_codes(&line).into_owned();

    assert_eq!(
        plain(format_lpm_publication_notice(&status).unwrap()),
        "Upload succeeded. The version is not available on LPM.dev Registry yet."
    );
    assert_eq!(
        plain(format_single_publish_success_summary(
            "@lpm.dev/acme.widget",
            "1.0.0",
            "10ms",
            Some(&status),
        )),
        "Done · uploaded @lpm.dev/acme.widget@1.0.0 in 10ms; version is not available yet"
    );
    assert_eq!(
        plain(format_multi_publish_success_summary(
            2,
            "10ms",
            Some(&status)
        )),
        "Done · completed 2 registry uploads in 10ms; LPM.dev version is not available yet"
    );
    assert_eq!(
        plain(format_multi_publish_partial_summary(1, 2, Some(&status))),
        "Completed 1 of 2 registry uploads. The LPM.dev version is not available yet."
    );
}

#[test]
fn active_publication_retains_the_normal_success_summary() {
    let status = LpmPublicationStatus::from_registry_response(&serde_json::json!({
        "publicationStatus": "active"
    }))
    .expect("active Registry response has a publication status");
    let summary = format_single_publish_success_summary(
        "@lpm.dev/acme.widget",
        "1.0.0",
        "10ms",
        Some(&status),
    );
    let summary = console::strip_ansi_codes(&summary).into_owned();

    assert_eq!(
        summary,
        "Done · published @lpm.dev/acme.widget@1.0.0 in 10ms"
    );
}

#[test]
fn unknown_publication_status_stays_successful_without_rendering_registry_text() {
    let status = LpmPublicationStatus::from_registry_value("future\u{1b}[31mstatus");
    let result = PublishResult {
        warnings: Vec::new(),
        target: "lpm".into(),
        success: true,
        error: None,
        auth: None,
        publication_status: Some(status),
        current_latest_version: None,
        publication_wait: None,
        duration: std::time::Duration::ZERO,
    };

    let notice = format_lpm_publication_notice(
        result
            .publication_status
            .as_ref()
            .expect("test result has publication status"),
    )
    .expect("unknown status has a safe human notice");
    let notice = console::strip_ansi_codes(&notice).into_owned();
    let json = publish_result_json(&result);

    assert!(result.success);
    assert_eq!(json["publication_status"], "future\u{1b}[31mstatus");
    assert!(!notice.contains("future"));
    assert!(!notice.contains('\u{1b}'));
}

#[test]
fn publication_wait_failure_preserves_successful_upload_in_json() {
    let result = PublishResult {
        warnings: Vec::new(),
        target: "lpm".into(),
        success: true,
        error: None,
        auth: None,
        publication_status: Some(LpmPublicationStatus::PendingReview),
        current_latest_version: Some("1.1.0".to_string()),
        publication_wait: Some(PublicationWaitResult::timed_out(Some(
            PublicationSnapshot {
                status: LpmPublicationStatus::PendingReview,
                current_latest_version: Some("1.1.0".to_string()),
                hold: None,
                swift: None,
            },
        ))),
        duration: std::time::Duration::ZERO,
    };

    let json = publish_result_json(&result);

    assert_eq!(json["success"], true);
    assert_eq!(json["publication_wait"]["success"], false);
    assert_eq!(json["publication_wait"]["status"], "pending_review");
    assert_eq!(json["publication_wait"]["hold"], serde_json::Value::Null);
    assert_eq!(json["publication_wait"]["swift"], serde_json::Value::Null);
}

#[test]
fn publication_wait_json_carries_the_registry_hold() {
    let hold = lpm_registry::PublicationHold {
        reason: Some("publication_intent_changed".into()),
        message: Some("Publish a new version.".into()),
        is_final: true,
    };
    let result = PublishResult {
        warnings: Vec::new(),
        target: "lpm".into(),
        success: true,
        error: None,
        auth: None,
        publication_status: Some(LpmPublicationStatus::Processing),
        current_latest_version: None,
        publication_wait: Some(PublicationWaitResult::held(PublicationSnapshot {
            status: LpmPublicationStatus::Processing,
            current_latest_version: None,
            hold: Some(hold),
            swift: None,
        })),
        duration: std::time::Duration::ZERO,
    };

    let json = publish_result_json(&result);

    assert_eq!(
        json["publication_wait"]["hold"],
        serde_json::json!({
            "reason": "publication_intent_changed",
            "message": "Publish a new version.",
            "final": true
        })
    );
    assert_eq!(json["publication_wait"]["status"], "processing");
}

const SWIFT_COMPILER_OUTPUT: &str =
    "Package.swift:3:8: error: no such module 'Foo'\nimport Foo\n       ^";
const SWIFT_REMEDY: &str = "Check that `swift package dump-package` succeeds for every manifest. Publishing 1.0.0 again replaces this release.";

fn swift_rejection(message: Option<&str>, remedy: Option<&str>) -> lpm_registry::SwiftReleaseState {
    lpm_registry::SwiftReleaseState {
        status: "rejected".into(),
        code: Some("invalid_manifest".into()),
        message: message.map(Into::into),
        remedy: remedy.map(Into::into),
    }
}

fn swift_rejected_wait(rejection: lpm_registry::SwiftReleaseState) -> PublicationWaitResult {
    PublicationWaitResult::terminal_snapshot(PublicationSnapshot {
        status: LpmPublicationStatus::Rejected,
        current_latest_version: Some("0.9.0".into()),
        hold: None,
        swift: Some(rejection),
    })
}

fn lpm_wait_result(wait: PublicationWaitResult) -> PublishResult {
    PublishResult {
        warnings: Vec::new(),
        target: "lpm".into(),
        success: true,
        error: None,
        auth: None,
        publication_status: wait.status.clone(),
        current_latest_version: wait.current_latest_version.clone(),
        publication_wait: Some(wait),
        duration: std::time::Duration::ZERO,
    }
}

fn plain_rows(rows: Vec<crate::install_ui::TerminalLine>) -> Vec<String> {
    rows.iter()
        .map(|row| console::strip_ansi_codes(row).into_owned())
        .collect()
}

#[test]
fn publication_wait_json_carries_the_swift_job_rejection() {
    let result = lpm_wait_result(swift_rejected_wait(swift_rejection(
        Some(SWIFT_COMPILER_OUTPUT),
        Some(SWIFT_REMEDY),
    )));

    let json = publish_result_json(&result);

    assert_eq!(json["success"], true, "the upload itself succeeded");
    assert_eq!(json["publication_status"], "rejected");
    assert_eq!(json["publication_wait"]["success"], false);
    assert_eq!(json["publication_wait"]["status"], "rejected");
    assert_eq!(json["publication_wait"]["hold"], serde_json::Value::Null);
    assert_eq!(
        json["publication_wait"]["swift"],
        serde_json::json!({
            "status": "rejected",
            "code": "invalid_manifest",
            "message": SWIFT_COMPILER_OUTPUT,
            "remedy": SWIFT_REMEDY,
        })
    );
    let error = json["publication_wait"]["error"].as_str().unwrap();
    assert!(error.contains(SWIFT_COMPILER_OUTPUT), "{error}");
    assert!(error.ends_with(SWIFT_REMEDY), "{error}");
    assert!(!error.contains("Do not publish"), "{error}");
}

#[test]
fn publication_wait_json_keeps_swift_fields_the_registry_left_out_as_null() {
    let result = lpm_wait_result(swift_rejected_wait(lpm_registry::SwiftReleaseState {
        status: "rejected".into(),
        code: None,
        message: None,
        remedy: None,
    }));

    let json = publish_result_json(&result);

    assert_eq!(
        json["publication_wait"]["swift"],
        serde_json::json!({
            "status": "rejected",
            "code": null,
            "message": null,
            "remedy": null,
        })
    );
}

#[test]
fn swift_rejection_rows_keep_compiler_output_lines_without_terminal_escapes() {
    let message = "Package.swift:3:8: error: no such module \u{1b}[31m'Foo'\u{1b}[0m\r\nimport Foo\n       ^\u{1b}]0;pwned\u{7}\n\n\tnote: \u{1b}[2Jexpanded here\rrewritten";

    let rows =
        format_swift_release_rejection_details(&swift_rejection(Some(message), Some(SWIFT_REMEDY)));

    for row in &rows {
        assert!(
            !row.contains("\u{1b}]"),
            "an OSC sequence got through: {row:?}"
        );
        assert!(!row.contains("\u{1b}[31m"), "a color got through: {row:?}");
        assert!(
            !row.contains("\u{1b}[2J"),
            "a screen clear got through: {row:?}"
        );
        assert!(
            !row.contains("pwned"),
            "an OSC payload got through: {row:?}"
        );
        assert!(
            !row.contains(['\r', '\n', '\u{7}']),
            "a control got through: {row:?}"
        );
    }
    assert_eq!(
        plain_rows(rows),
        [
            "    reason     Package.swift:3:8: error: no such module 'Foo'",
            "               import Foo",
            "                      ^",
            "",
            "               \tnote: expanded here?rewritten",
            "    fix        Check that `swift package dump-package` succeeds for every manifest. Publishing 1.0.0 again replaces this release.",
        ]
    );
}

#[test]
fn a_swift_rejection_without_text_still_says_why_and_what_to_fix() {
    let rows = format_swift_release_rejection_details(&swift_rejection(None, Some("  ")));

    assert_eq!(
        plain_rows(rows),
        [
            "    reason     LPM.dev Registry gave no reason.",
            "    fix        Publishing this version again replaces the rejected release.",
        ]
    );
}

#[test]
fn a_swift_rejection_failure_says_to_publish_the_same_version_again_and_a_review_rejection_says_not_to()
 {
    let swift_rejected = lpm_wait_result(swift_rejected_wait(swift_rejection(
        Some(SWIFT_COMPILER_OUTPUT),
        Some(SWIFT_REMEDY),
    )));
    let review_rejected = lpm_wait_result(PublicationWaitResult::terminal_snapshot(
        PublicationSnapshot {
            status: LpmPublicationStatus::Rejected,
            current_latest_version: None,
            hold: None,
            swift: None,
        },
    ));

    let swift_failure = swift_rejected.publication_failure();
    let review_failure = review_rejected.publication_failure();

    assert_eq!(
        swift_failure,
        Some(PublicationFailure::SwiftReleaseRejected)
    );
    assert_eq!(
        swift_failure.unwrap().summary(),
        "the upload succeeded, but LPM.dev Registry rejected the Swift release; fix it, then publish the same version again to replace it"
    );
    assert_eq!(review_failure, Some(PublicationFailure::NotConfirmed));
    assert!(
        review_failure
            .unwrap()
            .summary()
            .contains("do not publish the same version again")
    );
}

#[test]
fn a_swift_rejection_whose_text_sanitizes_to_nothing_falls_back_to_the_stand_ins() {
    let rows = format_swift_release_rejection_details(&swift_rejection(
        Some("\u{1b}]0;title\u{7}"),
        Some("\u{1b}[0m\n\u{1b}[2J"),
    ));

    assert_eq!(
        plain_rows(rows),
        [
            "    reason     LPM.dev Registry gave no reason.",
            "    fix        Publishing this version again replaces the rejected release.",
        ]
    );
}

#[test]
fn a_swift_rejection_drops_blank_lines_at_either_end_of_its_reason() {
    let rows = format_swift_release_rejection_details(&swift_rejection(
        Some("\u{1b}[0m\nPackage.swift:1:1: error: bad\n\t\n\u{1b}[0m"),
        Some(SWIFT_REMEDY),
    ));

    assert_eq!(
        plain_rows(rows),
        [
            "    reason     Package.swift:1:1: error: bad",
            &format!("    fix        {SWIFT_REMEDY}"),
        ]
    );
}

#[test]
fn a_wait_that_ended_while_the_swift_job_prepared_leaves_republishing_to_its_outcome() {
    let preparing = lpm_wait_result(PublicationWaitResult::timed_out(Some(
        PublicationSnapshot {
            status: LpmPublicationStatus::Processing,
            current_latest_version: None,
            hold: None,
            swift: Some(lpm_registry::SwiftReleaseState {
                status: "pending".into(),
                code: None,
                message: None,
                remedy: None,
            }),
        },
    )));

    let failure = preparing.publication_failure();

    assert_eq!(
        failure,
        Some(PublicationFailure::SwiftReleaseStillPreparing)
    );
    assert_eq!(
        failure.unwrap().summary(),
        "the upload succeeded, but LPM.dev Registry is still preparing the Swift release; the package page shows whether it was published or rejected, and only a rejected one can be published again under this version"
    );
}

#[test]
fn a_swift_republish_detail_waits_for_the_swift_job_again() {
    let detail = console::strip_ansi_codes(&format_swift_republish_detail()).into_owned();

    assert_eq!(detail, "  Publish again: lpm publish --lpm --wait");
}

#[test]
fn an_active_publication_is_no_publication_failure() {
    let active = lpm_wait_result(PublicationWaitResult::active());

    assert_eq!(active.publication_failure(), None);
}

#[test]
fn swift_preparation_hint_points_to_the_package_page_and_offers_wait_only_to_lpm_publish() {
    let plain =
        |line: crate::install_ui::TerminalLine| console::strip_ansi_codes(&line).into_owned();

    assert_eq!(
        plain(format_swift_preparation_hint(true)),
        "  LPM.dev Registry is checking the Swift manifests and signing the source archive, usually within a minute. The package page shows whether the release was published or rejected; next time, lpm publish --wait reports it here."
    );
    assert_eq!(
        plain(format_swift_preparation_hint(false)),
        "  LPM.dev Registry is checking the Swift manifests and signing the source archive, usually within a minute. The package page shows whether the release was published or rejected."
    );
}

#[test]
fn extract_swift_metadata_from_raw_dump() {
    // Realistic raw `swift package dump-package` output
    let raw = serde_json::json!({
        "name": "Hue",
        "toolsVersion": {
            "_version": "5.9.0",
            "experimentalFeatures": []
        },
        "platforms": [
            { "platformName": "ios", "version": "13.0", "options": [] },
            { "platformName": "macos", "version": "10.15", "options": [] },
            { "platformName": "watchos", "version": "6.0", "options": [] },
            { "platformName": "tvos", "version": "13.0", "options": [] },
            { "platformName": "visionos", "version": "1.0", "options": [] }
        ],
        "products": [
            {
                "name": "Hue",
                "type": { "library": ["automatic"] },
                "targets": ["Hue"],
                "settings": []
            }
        ],
        "targets": [
            {
                "name": "Hue",
                "type": "regular",
                "dependencies": [],
                "path": "Sources/Hue"
            },
            {
                "name": "HueTests",
                "type": "test",
                "dependencies": [{ "byName": ["Hue", null] }],
                "path": "Tests/HueTests"
            }
        ],
        "dependencies": [
            {
                "sourceControl": [{
                    "identity": "swift-argument-parser",
                    "location": { "remote": ["https://github.com/apple/swift-argument-parser.git"] },
                    "requirement": { "range": [{ "lowerBound": "1.0.0", "upperBound": "2.0.0" }] }
                }]
            }
        ]
    });

    let result = extract_swift_metadata(&raw);

    // toolsVersion: extracted as string
    assert_eq!(result["toolsVersion"], "5.9.0");

    // platforms: platformName → name
    let platforms = result["platforms"].as_array().unwrap();
    assert_eq!(platforms.len(), 5);
    assert_eq!(platforms[0]["name"], "ios");
    assert_eq!(platforms[0]["version"], "13.0");
    assert_eq!(platforms[1]["name"], "macos");
    assert_eq!(platforms[4]["name"], "visionos");

    // products: type object → string
    let products = result["products"].as_array().unwrap();
    assert_eq!(products[0]["name"], "Hue");
    assert_eq!(products[0]["type"], "library");

    // targets: byName array → { type, name }
    let targets = result["targets"].as_array().unwrap();
    assert_eq!(targets[0]["name"], "Hue");
    assert_eq!(targets[0]["type"], "regular");
    assert_eq!(targets[1]["name"], "HueTests");
    let test_deps = targets[1]["dependencies"].as_array().unwrap();
    assert_eq!(test_deps[0]["type"], "byName");
    assert_eq!(test_deps[0]["name"], "Hue");

    // dependencies: sourceControl array → flat
    let deps = result["dependencies"].as_array().unwrap();
    assert_eq!(deps[0]["type"], "sourceControl");
    assert_eq!(deps[0]["identity"], "swift-argument-parser");
    assert_eq!(
        deps[0]["location"],
        "https://github.com/apple/swift-argument-parser.git"
    );
}

#[test]
fn extract_swift_metadata_already_normalized() {
    // Pre-extracted format (from JS CLI) should pass through unchanged
    let extracted = serde_json::json!({
        "toolsVersion": "5.9.0",
        "platforms": [
            { "name": "ios", "version": "13.0" },
            { "name": "macos", "version": "10.15" }
        ],
        "products": [
            { "name": "Hue", "type": "library", "targets": ["Hue"] }
        ],
        "targets": [
            {
                "name": "HueTests",
                "type": "test",
                "dependencies": [{ "type": "byName", "name": "Hue" }]
            }
        ],
        "dependencies": [
            {
                "type": "sourceControl",
                "identity": "swift-argument-parser",
                "location": "https://github.com/apple/swift-argument-parser.git",
                "requirement": null
            }
        ]
    });

    let result = extract_swift_metadata(&extracted);

    assert_eq!(result["toolsVersion"], "5.9.0");
    assert_eq!(result["platforms"][0]["name"], "ios");
    assert_eq!(result["products"][0]["type"], "library");
    assert_eq!(result["targets"][0]["dependencies"][0]["type"], "byName");
    assert_eq!(result["dependencies"][0]["type"], "sourceControl");
    assert_eq!(
        result["dependencies"][0]["identity"],
        "swift-argument-parser"
    );
}

#[test]
fn extract_swift_metadata_empty_manifest() {
    let empty = serde_json::json!({});
    let result = extract_swift_metadata(&empty);

    assert!(result["toolsVersion"].is_null());
    assert_eq!(result["platforms"].as_array().unwrap().len(), 0);
    assert_eq!(result["products"].as_array().unwrap().len(), 0);
    assert_eq!(result["targets"].as_array().unwrap().len(), 0);
    assert_eq!(result["dependencies"].as_array().unwrap().len(), 0);
}

#[test]
fn extract_swift_metadata_filesystem_dependency() {
    let manifest = serde_json::json!({
        "toolsVersion": { "_version": "5.8.0" },
        "platforms": [],
        "products": [],
        "targets": [],
        "dependencies": [
            {
                "fileSystem": [{
                    "identity": "local-utils",
                    "path": "../local-utils"
                }]
            }
        ]
    });

    let result = extract_swift_metadata(&manifest);
    let deps = result["dependencies"].as_array().unwrap();
    assert_eq!(deps[0]["type"], "fileSystem");
    assert_eq!(deps[0]["identity"], "local-utils");
    assert_eq!(deps[0]["path"], "../local-utils");
}

// ─── Orchestration: config validation edge cases ─────────────

#[test]
fn resolve_targets_all_invalid_entries_errors() {
    // All entries are typos — should error, not silently produce empty vec
    let config = lpm_json::PublishConfig {
        registries: vec!["nmm".into(), "githb".into(), "foobar".into()],
        lpm: None,
        npm: None,
        github: None,
        gitlab: None,
    };
    let result = resolve_targets(false, false, false, false, None, Some(&config));
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("publish.registries[0], publish.registries[1], publish.registries[2]"),
        "{err}"
    );
}

#[test]
fn resolve_targets_mixed_valid_and_invalid_errors() {
    // One valid + one invalid — should still error (strict validation)
    let config = lpm_json::PublishConfig {
        registries: vec!["npm".into(), "typo".into()],
        lpm: None,
        npm: None,
        github: None,
        gitlab: None,
    };
    let result = resolve_targets(false, false, false, false, None, Some(&config));
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown publish registries in lpm.json: publish.registries[1]."),
        "{err}"
    );
}

#[test]
fn resolve_targets_empty_registries_defaults_to_lpm() {
    // Empty registries array falls through to default LPM
    let config = lpm_json::PublishConfig {
        registries: vec![],
        lpm: None,
        npm: None,
        github: None,
        gitlab: None,
    };
    let targets = resolve_targets(false, false, false, false, None, Some(&config)).unwrap();
    assert_eq!(targets, vec![PublishTarget::Lpm]);
}

fn configured_targets_in(dir: &std::path::Path) -> Result<Vec<PublishTarget>, String> {
    let root = std::sync::Arc::new(
        cap_std::fs::Dir::open_ambient_dir(dir, cap_std::ambient_authority()).unwrap(),
    );
    configured_publish_targets(&root, dir).map_err(|error| error.to_string())
}

#[test]
fn configured_publish_targets_default_to_lpm_without_an_lpm_json() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        configured_targets_in(dir.path()),
        Ok(vec![PublishTarget::Lpm])
    );
}

#[test]
fn configured_publish_targets_read_an_lpm_json_that_starts_with_a_byte_order_mark() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("lpm.json"),
        "\u{feff}{\"publish\":{\"registries\":[\"npm\"]}}",
    )
    .unwrap();
    assert_eq!(
        configured_targets_in(dir.path()),
        Ok(vec![PublishTarget::Npm])
    );
}

#[test]
fn configured_publish_targets_refuse_an_lpm_json_publishing_would_refuse() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("lpm.json"),
        r#"{"publish":{"registries":["lpm"],}}"#,
    )
    .unwrap();
    let error = configured_targets_in(dir.path()).unwrap_err();
    assert!(error.contains("lpm.json"), "{error}");
}

#[cfg(unix)]
#[test]
fn configured_publish_targets_never_follow_an_lpm_json_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::write(
        elsewhere.path().join("lpm.json"),
        r#"{"publish":{"registries":["npm"]}}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink(
        elsewhere.path().join("lpm.json"),
        dir.path().join("lpm.json"),
    )
    .unwrap();
    let error = configured_targets_in(dir.path()).unwrap_err();
    assert!(error.contains("became unsafe"), "{error}");
}

#[test]
fn resolve_targets_custom_https_url_accepted() {
    let config = lpm_json::PublishConfig {
        registries: vec!["https://npm.corp.com".into(), "lpm".into()],
        lpm: None,
        npm: None,
        github: None,
        gitlab: None,
    };
    let targets = resolve_targets(false, false, false, false, None, Some(&config)).unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(
        targets[0],
        PublishTarget::Custom("https://npm.corp.com".into())
    );
    assert_eq!(targets[1], PublishTarget::Lpm);
}

// ─── Orchestration: integrity_to_sha512_hex ──────────────────

#[test]
fn integrity_to_sha512_hex_roundtrips() {
    use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
    use sha2::{Digest, Sha512};

    let data = b"test tarball data";
    let mut hasher = Sha512::new();
    hasher.update(data);
    let hash_bytes = hasher.finalize();
    let integrity = format!("sha512-{}", BASE64.encode(hash_bytes));

    let hex = integrity_to_sha512_hex(&integrity);

    // Should be 128 hex chars (512 bits / 4 bits per char)
    assert_eq!(hex.len(), 128);
    // Should match direct hex encoding
    assert_eq!(hex, hex::encode(hash_bytes));
}

// ─── Orchestration: deduplicate_targets ───────────────────────

#[test]
fn deduplicate_preserves_order() {
    let targets = vec![
        PublishTarget::Npm,
        PublishTarget::Lpm,
        PublishTarget::Npm,
        PublishTarget::GitHub,
        PublishTarget::Lpm,
    ];
    let deduped = deduplicate_targets(targets);
    assert_eq!(
        deduped,
        vec![
            PublishTarget::Npm,
            PublishTarget::Lpm,
            PublishTarget::GitHub
        ]
    );
}

#[test]
fn deduplicate_custom_urls_by_value() {
    let targets = vec![
        PublishTarget::Custom("https://a.com".into()),
        PublishTarget::Custom("https://b.com".into()),
        PublishTarget::Custom("https://a.com".into()),
    ];
    let deduped = deduplicate_targets(targets);
    assert_eq!(deduped.len(), 2);
    assert_eq!(deduped[0].key(), "https://a.com");
    assert_eq!(deduped[1].key(), "https://b.com");
}

#[test]
fn deduplicate_custom_urls_by_normalized_publication_endpoint() {
    let targets = vec![
        PublishTarget::Custom("https://REGISTRY.example.test:443/npm/".into()),
        PublishTarget::Custom("https://registry.example.test/npm".into()),
    ];

    let deduped = deduplicate_targets(targets);

    assert_eq!(
        deduped,
        vec![PublishTarget::Custom(
            "https://REGISTRY.example.test:443/npm/".into()
        )]
    );
}

// ─── Orchestration: provenance hash binding ──────────────────

#[test]
fn provenance_hash_matches_rewritten_tarball() {
    // This proves the core invariant: after tarball rewriting, the hash
    // used for provenance must match the actual uploaded artifact.
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path();

    std::fs::write(
        project.join("package.json"),
        r#"{"name": "@lpm.dev/neo.pkg", "version": "1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(project.join("index.js"), "exports.x = 1").unwrap();

    let pkg_json: serde_json::Value =
        serde_json::from_str(r#"{"name": "@lpm.dev/neo.pkg", "version": "1.0.0"}"#).unwrap();
    let (original_tarball, _) = publish_common::create_tarball(project, &pkg_json).unwrap();

    // Simulate what the publish loop does for a renamed npm target
    let npm_name = "@tolga/pkg";
    let rewritten =
        publish_common::rewrite_tarball_name(&original_tarball, "@lpm.dev/neo.pkg", npm_name)
            .unwrap();

    // Compute hashes the way provenance does (via integrity_to_sha512_hex)
    let final_hashes = publish_common::compute_hashes(&rewritten);
    let provenance_hex = integrity_to_sha512_hex(&final_hashes.integrity);

    // Independently compute SHA-512 hex directly from the rewritten bytes
    use sha2::{Digest, Sha512};
    let mut hasher = Sha512::new();
    hasher.update(&rewritten);
    let direct_hex = hex::encode(hasher.finalize());

    assert_eq!(
        provenance_hex, direct_hex,
        "provenance hash must match direct SHA-512 of the rewritten tarball"
    );
}

#[test]
fn lpm_renamed_publish_dist_hashes_match_rewritten_tarball() {
    // When the LPM name differs, version_data.dist must be recomputed
    // from the rewritten tarball.
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path();

    std::fs::write(
        project.join("package.json"),
        r#"{"name": "original-name", "version": "2.0.0"}"#,
    )
    .unwrap();
    std::fs::write(project.join("lib.js"), "module.exports = {}").unwrap();

    let pkg_json: serde_json::Value =
        serde_json::from_str(r#"{"name": "original-name", "version": "2.0.0"}"#).unwrap();
    let (original_tarball, _) = publish_common::create_tarball(project, &pkg_json).unwrap();

    let original_hashes = publish_common::compute_hashes(&original_tarball);

    // Rewrite to LPM name
    let lpm_name = "@lpm.dev/neo.pkg";
    let lpm_tarball =
        publish_common::rewrite_tarball_name(&original_tarball, "original-name", lpm_name).unwrap();
    let lpm_hashes = publish_common::compute_hashes(&lpm_tarball);

    // The dist hashes on the LPM version data should use lpm_hashes, not original_hashes
    assert_ne!(
        original_hashes.shasum, lpm_hashes.shasum,
        "original and rewritten hashes must differ"
    );

    // Simulate what the publish loop now does: recompute dist
    let mut version_data = serde_json::json!({
        "dist": {
            "shasum": original_hashes.shasum,
            "integrity": original_hashes.integrity,
        }
    });

    // Recompute dist metadata from the bytes that will be uploaded.
    if lpm_name != "original-name" {
        version_data["dist"] = serde_json::json!({
            "shasum": lpm_hashes.shasum,
            "integrity": lpm_hashes.integrity,
        });
    }

    assert_eq!(
        version_data["dist"]["shasum"].as_str().unwrap(),
        lpm_hashes.shasum,
        "dist.shasum must match rewritten LPM tarball"
    );
}

#[test]
fn lpm_package_url_uses_only_the_configured_http_origin() {
    assert_eq!(
        lpm_package_url(
            "http://user:password@127.0.0.1:3000/api/registry/?token=secret#fragment",
            "@lpm.dev/acme.widget",
        )
        .as_deref(),
        Some("http://127.0.0.1:3000/acme.widget")
    );
}

#[test]
fn lpm_package_url_rejects_invalid_registry_urls() {
    for registry in ["not-a-url", "file:///tmp/registry"] {
        assert_eq!(lpm_package_url(registry, "@lpm.dev/acme.widget"), None);
    }
}
