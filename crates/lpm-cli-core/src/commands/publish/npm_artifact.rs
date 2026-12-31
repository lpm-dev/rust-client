use super::types::{
    LoadedProvenanceFile, NpmTargetArtifact, NpmTargetArtifactInput, ResolvedProvenance,
};
use super::version_data::integrity_to_sha512_hex;
use crate::commands::publish_common::NpmProvenanceAttachment;
use crate::{install_ui, provenance, sigstore};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use lpm_common::LpmError;
use std::io::Read as _;
use std::path::Path;

pub(super) const PROVENANCE_FILE_MAX_BYTES: u64 = 10 * 1024 * 1024;
const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
const IN_TOTO_STATEMENT_V01: &str = "https://in-toto.io/Statement/v0.1";
const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";
const SLSA_PROVENANCE_V02: &str = "https://slsa.dev/provenance/v0.2";
const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const SIGSTORE_BUNDLE_V03_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

pub(crate) async fn prepare_npm_target_artifact(
    input: NpmTargetArtifactInput<'_>,
) -> Result<NpmTargetArtifact, LpmError> {
    let npm_version = crate::commands::publish_common::strip_semver_build_metadata(input.version);
    let mut version_data = input.base_version_data.clone();
    if let Some(root) = version_data.as_object_mut() {
        root.insert("name".to_string(), serde_json::json!(input.npm_name));
        root.insert("version".to_string(), serde_json::json!(npm_version));
        root.insert(
            "_id".to_string(),
            serde_json::json!(format!("{}@{npm_version}", input.npm_name)),
        );
        let raw_bin = input.source_bin_string.map(str::to_string).or_else(|| {
            root.get("bin")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        });
        if let Some(raw_bin) = raw_bin {
            if let Some(path) = lpm_workspace::normalize_bin_path(&raw_bin) {
                let cmd = lpm_workspace::normalize_bin_command_name(input.npm_name).to_string();
                let mut map = serde_json::Map::new();
                map.insert(cmd, serde_json::Value::String(path));
                root.insert("bin".to_string(), serde_json::Value::Object(map));
            } else {
                root.remove("bin");
            }
        }
    }
    let mut provenance_attachment = None;
    if let Some(provenance) = input.provenance_context {
        let sha512_hex = integrity_to_sha512_hex(&input.final_tarball_hashes.integrity);
        let expected_subject = lpm_common::npm_package_purl(input.npm_name, npm_version);

        match provenance {
            ResolvedProvenance::Generate(context) => {
                let slsa = provenance::build_slsa_statement(
                    &context.ci,
                    input.npm_name,
                    npm_version,
                    &sha512_hex,
                );
                let slsa_json = serde_json::to_vec(&slsa).map_err(|e| {
                    LpmError::Internal(format!("failed to serialize SLSA statement: {e}"))
                })?;

                let bundle = sigstore::sign_and_record(&context.jwt, &slsa_json)
                    .await
                    .map_err(|error| sigstore_signing_failed(error, "provenance"))?;

                if !input.json_output {
                    install_ui::done_untrusted(&format!(
                        "Sigstore provenance generated for {} → Rekor",
                        input.target_label
                    ));
                }
                let bundle_data = serde_json::to_string(&bundle).map_err(|e| {
                    LpmError::Internal(format!("failed to serialize Sigstore bundle: {e}"))
                })?;
                let bundle_json = serde_json::to_value(&bundle).map_err(|e| {
                    LpmError::Internal(format!("failed to encode Sigstore bundle: {e}"))
                })?;
                version_data["_provenance"] = bundle_json.clone();
                version_data["_npmProvenanceAttestations"] = bundle_json;
                provenance_attachment = Some(NpmProvenanceAttachment {
                    media_type: bundle.media_type.into(),
                    data: bundle_data.into(),
                });
            }
            ResolvedProvenance::File(file) => {
                validate_provenance_file_for_target(file, &expected_subject, &sha512_hex)?;
                provenance_attachment = Some(file.attachment.clone());
            }
        }
    }

    Ok(NpmTargetArtifact {
        tarball_hashes: input.final_tarball_hashes,
        version_data,
        provenance_attachment,
    })
}

/// Says the publish stopped because Sigstore signing failed, keeping the
/// signing failure's own code. `requirement` names what asked for the
/// provenance.
pub(super) fn sigstore_signing_failed(error: LpmError, requirement: &str) -> LpmError {
    crate::commands::npmrc::report_note(error.with_note(format!(
        "Sigstore provenance failed. Publish aborted because {requirement} requires successful provenance generation."
    )))
}

pub(crate) async fn load_provenance_file(path: &Path) -> Result<LoadedProvenanceFile, LpmError> {
    let file = open_provenance_file(path)?;
    let bytes = read_open_provenance_file(file, path)?;
    parse_provenance_file_bytes(path, bytes).await
}

pub(super) async fn load_provenance_bytes(
    path: &Path,
    bytes: Vec<u8>,
) -> Result<LoadedProvenanceFile, LpmError> {
    if bytes.len() as u64 > PROVENANCE_FILE_MAX_BYTES {
        return Err(provenance_file_too_large(path, bytes.len() as u64));
    }
    parse_provenance_file_bytes(path, bytes).await
}

pub(super) fn read_open_provenance_file(
    file: std::fs::File,
    path: &Path,
) -> Result<Vec<u8>, LpmError> {
    let metadata = file
        .metadata()
        .map_err(|error| provenance_file_unreadable(path, &error))?;
    if !metadata.is_file() || provenance_metadata_is_link_or_reparse(&metadata) {
        return Err(provenance_file_not_regular(path));
    }
    read_open_provenance_file_with_known_size(file, path, metadata.len())
}

/// The provenance bundle at `path` couldn't be opened, for `cause`.
pub(super) fn provenance_file_unopenable(path: &Path, cause: &std::io::Error) -> LpmError {
    LpmError::ProvenanceSigning(format!(
        "could not open provenance file {}: {cause}",
        path.display()
    ))
}

fn provenance_file_unreadable(path: &Path, cause: &std::io::Error) -> LpmError {
    LpmError::ProvenanceSigning(format!(
        "could not read provenance file {}: {cause}",
        path.display()
    ))
}

pub(super) fn provenance_file_not_regular(path: &Path) -> LpmError {
    LpmError::ProvenanceSigning(format!(
        "provenance file {} must be a regular file",
        path.display()
    ))
}

pub(super) fn read_open_provenance_file_with_known_size(
    mut file: std::fs::File,
    path: &Path,
    known_size: u64,
) -> Result<Vec<u8>, LpmError> {
    if known_size > PROVENANCE_FILE_MAX_BYTES {
        return Err(provenance_file_too_large(path, known_size));
    }
    let mut limited = file.by_ref().take(PROVENANCE_FILE_MAX_BYTES + 1);
    let mut bytes = Vec::with_capacity(known_size.min(PROVENANCE_FILE_MAX_BYTES) as usize);
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| provenance_file_unreadable(path, &error))?;
    if bytes.len() as u64 > PROVENANCE_FILE_MAX_BYTES {
        return Err(LpmError::ProvenanceSigning(format!(
            "provenance file {} is too large (read more than {PROVENANCE_FILE_MAX_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(bytes)
}

fn provenance_file_too_large(path: &Path, size: u64) -> LpmError {
    LpmError::ProvenanceSigning(format!(
        "provenance file {} is too large ({size} bytes, max {PROVENANCE_FILE_MAX_BYTES})",
        path.display()
    ))
}

async fn parse_provenance_file_bytes(
    path: &Path,
    bytes: Vec<u8>,
) -> Result<LoadedProvenanceFile, LpmError> {
    let data: std::sync::Arc<str> = String::from_utf8(bytes)
        .map_err(|e| {
            LpmError::ProvenanceSigning(format!(
                "invalid provenance file {}: expected UTF-8 Sigstore bundle JSON: {e}",
                path.display()
            ))
        })?
        .into();
    let bundle: serde_json::Value = serde_json::from_str(&data).map_err(|e| {
        LpmError::ProvenanceSigning(format!(
            "invalid provenance file {}: expected Sigstore bundle JSON: {e}",
            path.display()
        ))
    })?;
    let media_type = validate_provenance_bundle_media_type(&bundle)?.to_string();
    let statement = provenance_statement_from_bundle(&bundle)?;
    validate_slsa_provenance_statement(&statement)?;

    let verified = crate::sigstore_verify::verify_sigstore_bundle_refreshing(
        data.as_bytes(),
        &crate::sigstore_verify::IdentityExpectations::none(),
        crate::sigstore_verify::VerifyOptions::npm_attestation(),
        crate::sigstore_verify::TrustRefresh::WhenMissing,
    )
    .await
    .map_err(|e| {
        LpmError::ProvenanceSigning(format!(
            "provenance file {} failed Sigstore verification: {e}",
            path.display()
        ))
    })?;
    validate_identity_matches_predicate(&statement, &verified)?;

    Ok(LoadedProvenanceFile {
        attachment: NpmProvenanceAttachment {
            media_type: media_type.into(),
            data,
        },
        statement,
    })
}

#[cfg(unix)]
fn open_provenance_file(path: &Path) -> Result<std::fs::File, LpmError> {
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| provenance_file_unopenable(path, &error))
}

#[cfg(windows)]
fn open_provenance_file(path: &Path) -> Result<std::fs::File, LpmError> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|error| provenance_file_unopenable(path, &error))
}

#[cfg(not(any(unix, windows)))]
fn open_provenance_file(path: &Path) -> Result<std::fs::File, LpmError> {
    std::fs::File::open(path).map_err(|error| provenance_file_unopenable(path, &error))
}

#[cfg(not(windows))]
fn provenance_metadata_is_link_or_reparse(metadata: &std::fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(windows)]
fn provenance_metadata_is_link_or_reparse(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn validate_provenance_file_for_target(
    file: &LoadedProvenanceFile,
    expected_subject: &str,
    expected_sha512_hex: &str,
) -> Result<(), LpmError> {
    validate_provenance_statement_subject(&file.statement, expected_subject, expected_sha512_hex)
}

fn validate_provenance_bundle_media_type(bundle: &serde_json::Value) -> Result<&str, LpmError> {
    let media_type = bundle
        .get("mediaType")
        .and_then(|value| value.as_str())
        .ok_or_else(|| {
            LpmError::ProvenanceSigning("provenance bundle is missing mediaType".into())
        })?;
    if !matches!(
        media_type,
        sigstore::SIGSTORE_BUNDLE_MEDIA_TYPE | SIGSTORE_BUNDLE_V03_MEDIA_TYPE
    ) {
        return Err(LpmError::ProvenanceSigning(format!(
            "provenance bundle mediaType is not supported (expected {:?} or {SIGSTORE_BUNDLE_V03_MEDIA_TYPE:?})",
            sigstore::SIGSTORE_BUNDLE_MEDIA_TYPE
        )));
    }
    Ok(media_type)
}

fn provenance_statement_from_bundle(
    bundle: &serde_json::Value,
) -> Result<serde_json::Value, LpmError> {
    let payload_type = bundle
        .get("dsseEnvelope")
        .and_then(|envelope| envelope.get("payloadType"))
        .and_then(|value| value.as_str())
        .ok_or_else(|| {
            LpmError::ProvenanceSigning("provenance bundle missing dsseEnvelope.payloadType".into())
        })?;
    if payload_type != IN_TOTO_PAYLOAD_TYPE {
        return Err(LpmError::ProvenanceSigning(format!(
            "provenance bundle dsseEnvelope.payloadType is not supported (expected {IN_TOTO_PAYLOAD_TYPE:?})"
        )));
    }
    let payload = bundle
        .get("dsseEnvelope")
        .and_then(|envelope| envelope.get("payload"))
        .and_then(|value| value.as_str())
        .ok_or_else(|| {
            LpmError::ProvenanceSigning("provenance bundle missing dsseEnvelope.payload".into())
        })?;
    let payload_bytes = BASE64.decode(payload.as_bytes()).map_err(|e| {
        LpmError::ProvenanceSigning(format!("provenance bundle payload is not base64: {e}"))
    })?;
    serde_json::from_slice(&payload_bytes).map_err(|e| {
        LpmError::ProvenanceSigning(format!("provenance bundle payload is not valid JSON: {e}"))
    })
}

fn validate_slsa_provenance_statement(statement: &serde_json::Value) -> Result<(), LpmError> {
    let statement_type = statement
        .get("_type")
        .and_then(|value| value.as_str())
        .ok_or_else(|| {
            LpmError::ProvenanceSigning("provenance statement is missing _type".into())
        })?;
    if !matches!(statement_type, IN_TOTO_STATEMENT_V1 | IN_TOTO_STATEMENT_V01) {
        return Err(LpmError::ProvenanceSigning(format!(
            "provenance statement _type is not supported (expected {IN_TOTO_STATEMENT_V1:?} or {IN_TOTO_STATEMENT_V01:?})"
        )));
    }
    let predicate_type = statement
        .get("predicateType")
        .and_then(|value| value.as_str())
        .ok_or_else(|| {
            LpmError::ProvenanceSigning("provenance statement is missing predicateType".into())
        })?;
    if !matches!(predicate_type, SLSA_PROVENANCE_V1 | SLSA_PROVENANCE_V02) {
        return Err(LpmError::ProvenanceSigning(format!(
            "provenance statement predicateType is not supported (expected {SLSA_PROVENANCE_V1:?} or {SLSA_PROVENANCE_V02:?})"
        )));
    }
    statement
        .get("predicate")
        .and_then(|value| value.as_object())
        .ok_or_else(|| {
            LpmError::ProvenanceSigning("provenance statement is missing predicate".into())
        })?;
    source_repository_from_statement(statement)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            LpmError::ProvenanceSigning(
                "provenance statement is missing source repository metadata".into(),
            )
        })?;
    Ok(())
}

fn validate_identity_matches_predicate(
    statement: &serde_json::Value,
    verified: &crate::sigstore_verify::VerifiedProvenance,
) -> Result<(), LpmError> {
    let publisher = verified.snapshot.publisher.as_deref().ok_or_else(|| {
        LpmError::ProvenanceSigning(
            "provenance signing identity is not supported and cannot be bound to the statement"
                .into(),
        )
    })?;
    let repo = publisher.strip_prefix("github:").ok_or_else(|| {
        LpmError::ProvenanceSigning(format!(
            "provenance signing identity {publisher:?} is not supported and cannot be bound to the statement"
        ))
    })?;
    let expected_repository = normalize_source_repository(&format!("https://github.com/{repo}"));
    let actual_repository = source_repository_from_statement(statement)
        .map(normalize_source_repository)
        .ok_or_else(|| {
            LpmError::ProvenanceSigning(
                "provenance statement is missing source repository metadata".into(),
            )
        })?;
    if actual_repository != expected_repository {
        return Err(LpmError::ProvenanceSigning(format!(
            "provenance statement workflow repository {:?} does not match signing identity {:?}",
            lpm_http::redact_url_secrets(&actual_repository),
            lpm_http::redact_url_secrets(&expected_repository),
        )));
    }
    if let Some(expected_path) = verified.snapshot.workflow_path.as_deref()
        && let Some(actual_path) = workflow_path_from_statement(statement)
        && actual_path != expected_path
    {
        return Err(LpmError::ProvenanceSigning(format!(
            "provenance statement workflow path {actual_path:?} does not match signing identity {expected_path:?}"
        )));
    }
    if let Some(expected_ref) = verified.snapshot.workflow_ref.as_deref()
        && let Some(actual_ref) = workflow_ref_from_statement(statement)
        && actual_ref != expected_ref
    {
        return Err(LpmError::ProvenanceSigning(format!(
            "provenance statement workflow ref {actual_ref:?} does not match signing identity {expected_ref:?}"
        )));
    }
    Ok(())
}

fn source_repository_from_statement(statement: &serde_json::Value) -> Option<&str> {
    statement
        .pointer("/predicate/buildDefinition/externalParameters/workflow/repository")
        .and_then(|value| value.as_str())
        .or_else(|| {
            statement
                .pointer("/predicate/invocation/configSource/uri")
                .and_then(|value| value.as_str())
        })
}

fn workflow_path_from_statement(statement: &serde_json::Value) -> Option<&str> {
    statement
        .pointer("/predicate/buildDefinition/externalParameters/workflow/path")
        .and_then(|value| value.as_str())
}

fn workflow_ref_from_statement(statement: &serde_json::Value) -> Option<&str> {
    statement
        .pointer("/predicate/buildDefinition/externalParameters/workflow/ref")
        .and_then(|value| value.as_str())
}

fn normalize_source_repository(value: &str) -> String {
    let trimmed = value.trim();
    let without_scheme = trimmed.strip_prefix("git+").unwrap_or(trimmed);
    let without_trailing_slash = without_scheme.trim_end_matches('/');
    without_trailing_slash
        .strip_suffix(".git")
        .unwrap_or(without_trailing_slash)
        .to_string()
}

fn validate_provenance_statement_subject(
    statement: &serde_json::Value,
    expected_subject: &str,
    expected_sha512_hex: &str,
) -> Result<(), LpmError> {
    let subjects = statement
        .get("subject")
        .and_then(|value| value.as_array())
        .ok_or_else(|| {
            LpmError::ProvenanceSigning("provenance statement has no subject array".into())
        })?;
    if subjects.len() != 1 {
        return Err(LpmError::ProvenanceSigning(format!(
            "provenance statement must contain exactly one subject, got {}",
            subjects.len()
        )));
    }
    let subject = &subjects[0];
    let actual_subject = subject
        .get("name")
        .and_then(|value| value.as_str())
        .ok_or_else(|| LpmError::ProvenanceSigning("provenance subject is missing name".into()))?;
    if actual_subject != expected_subject {
        return Err(LpmError::ProvenanceSigning(format!(
            "provenance subject {actual_subject:?} does not match package {expected_subject:?}"
        )));
    }
    let actual_digest = subject
        .get("digest")
        .and_then(|digest| digest.get("sha512"))
        .and_then(|value| value.as_str())
        .ok_or_else(|| {
            LpmError::ProvenanceSigning("provenance subject is missing digest.sha512".into())
        })?;
    if actual_digest != expected_sha512_hex {
        return Err(LpmError::ProvenanceSigning(
            "provenance subject digest does not match the final tarball".into(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_sigstore_signing_keeps_its_own_code_and_says_the_publish_stopped() {
        let error = sigstore_signing_failed(
            LpmError::Network("Fulcio request failed: connection refused".into()),
            "--provenance",
        );

        assert_eq!(error.error_code(), "network");
        let message = error.to_string();
        assert!(
            message.contains("Fulcio request failed: connection refused"),
            "{message}"
        );
        assert!(
            message.contains(
                "Sigstore provenance failed. Publish aborted because --provenance requires successful provenance generation."
            ),
            "{message}"
        );
    }

    #[test]
    fn an_unreadable_provenance_bundle_reports_provenance_signing() {
        let error = provenance_statement_from_bundle(&serde_json::json!({})).unwrap_err();

        assert_eq!(error.error_code(), "provenance_signing");
    }

    fn statement_with_subject(subject: &str, sha512: &str) -> serde_json::Value {
        serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{
                "name": subject,
                "digest": {"sha512": sha512}
            }],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "workflow": {
                            "repository": "https://github.com/owner/repo",
                            "path": ".github/workflows/publish.yml",
                            "ref": "refs/heads/main"
                        }
                    }
                }
            }
        })
    }

    fn slsa_v0_2_statement_with_subject(subject: &str, sha512: &str) -> serde_json::Value {
        serde_json::json!({
            "_type": "https://in-toto.io/Statement/v0.1",
            "subject": [{
                "name": subject,
                "digest": {"sha512": sha512}
            }],
            "predicateType": "https://slsa.dev/provenance/v0.2",
            "predicate": {
                "builder": {"id": "https://gitlab.com/gitlab-org/gitlab-runner"},
                "buildType": "https://gitlab.com/gitlab-org/gitlab/-/blob/master/doc/ci/yaml/README.md",
                "invocation": {
                    "configSource": {
                        "uri": "git+https://gitlab.com/owner/repo.git",
                        "digest": {"sha1": "abc123"},
                        "entryPoint": "publish"
                    }
                }
            }
        })
    }

    fn bundle_with_statement(statement: &serde_json::Value) -> serde_json::Value {
        let payload_b64 = BASE64.encode(serde_json::to_vec(statement).unwrap());
        serde_json::json!({
            "mediaType": sigstore::SIGSTORE_BUNDLE_MEDIA_TYPE,
            "dsseEnvelope": {
                "payloadType": "application/vnd.in-toto+json",
                "payload": payload_b64,
                "signatures": []
            },
            "verificationMaterial": {
                "x509CertificateChain": {"certificates": []},
                "tlogEntries": []
            }
        })
    }

    #[test]
    fn validate_provenance_statement_subject_accepts_matching_subject_and_digest() {
        let statement = statement_with_subject("pkg:npm/%40scope/pkg@1.0.0", "abc123");
        validate_provenance_statement_subject(&statement, "pkg:npm/%40scope/pkg@1.0.0", "abc123")
            .unwrap();
    }

    #[test]
    fn validate_provenance_statement_subject_rejects_mismatched_digest() {
        let statement = statement_with_subject("pkg:npm/%40scope/pkg@1.0.0", "abc123");
        let err = validate_provenance_statement_subject(
            &statement,
            "pkg:npm/%40scope/pkg@1.0.0",
            "def456",
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("digest does not match the final tarball")
        );
    }

    #[test]
    fn provenance_statement_from_bundle_requires_in_toto_payload_type() {
        let statement = statement_with_subject("pkg:npm/pkg@1.0.0", "abc123");
        let mut bundle = bundle_with_statement(&statement);
        bundle["dsseEnvelope"]["payloadType"] = serde_json::json!("application/json");

        let err = provenance_statement_from_bundle(&bundle).unwrap_err();

        assert!(err.to_string().contains("payloadType"));
    }

    #[test]
    fn validate_provenance_bundle_media_type_accepts_v0_3_bundle() {
        let statement = statement_with_subject("pkg:npm/pkg@1.0.0", "abc123");
        let mut bundle = bundle_with_statement(&statement);
        bundle["mediaType"] = serde_json::json!(SIGSTORE_BUNDLE_V03_MEDIA_TYPE);

        let media_type = validate_provenance_bundle_media_type(&bundle).unwrap();

        assert_eq!(media_type, SIGSTORE_BUNDLE_V03_MEDIA_TYPE);
    }

    #[test]
    fn validate_slsa_provenance_statement_requires_slsa_predicate() {
        let mut statement = statement_with_subject("pkg:npm/pkg@1.0.0", "abc123");
        statement["predicateType"] = serde_json::json!("https://example.com/not-slsa");

        let err = validate_slsa_provenance_statement(&statement).unwrap_err();

        assert!(err.to_string().contains("predicateType"));
    }

    #[test]
    fn validate_slsa_provenance_statement_accepts_npm_slsa_v0_2_shape() {
        let statement = slsa_v0_2_statement_with_subject("pkg:npm/pkg@1.0.0", "abc123");

        validate_slsa_provenance_statement(&statement).unwrap();
    }

    #[test]
    fn validate_identity_matches_predicate_accepts_normalized_v0_2_git_uri() {
        let statement = slsa_v0_2_statement_with_subject("pkg:npm/pkg@1.0.0", "abc123");
        let verified = crate::sigstore_verify::VerifiedProvenance {
            snapshot: lpm_workspace::ProvenanceSnapshot {
                present: true,
                publisher: Some("github:owner/repo".into()),
                workflow_path: Some(".github/workflows/publish.yml".into()),
                workflow_ref: Some("refs/heads/main".into()),
                attestation_cert_sha256: Some("sha256-test".into()),
            },
            build: Default::default(),
            statement: statement.clone(),
            signed_at: std::time::SystemTime::UNIX_EPOCH,
            leaf_cert_sha256: "sha256-test".into(),
            log_id: "log".into(),
            log_index: 1,
        };
        let mut statement = statement;
        statement["predicate"]["invocation"]["configSource"]["uri"] =
            serde_json::json!("git+https://github.com/owner/repo.git");

        validate_identity_matches_predicate(&statement, &verified).unwrap();
    }

    #[test]
    fn validate_identity_matches_predicate_rejects_github_repository_mismatch() {
        let mut statement = statement_with_subject("pkg:npm/pkg@1.0.0", "abc123");
        statement["predicate"]["buildDefinition"]["externalParameters"]["workflow"]["repository"] =
            serde_json::json!("https://github.com/other/repo");
        let verified = crate::sigstore_verify::VerifiedProvenance {
            snapshot: lpm_workspace::ProvenanceSnapshot {
                present: true,
                publisher: Some("github:owner/repo".into()),
                workflow_path: Some(".github/workflows/publish.yml".into()),
                workflow_ref: Some("refs/heads/main".into()),
                attestation_cert_sha256: Some("sha256-test".into()),
            },
            build: Default::default(),
            statement: statement.clone(),
            signed_at: std::time::SystemTime::UNIX_EPOCH,
            leaf_cert_sha256: "sha256-test".into(),
            log_id: "log".into(),
            log_index: 1,
        };

        let err = validate_identity_matches_predicate(&statement, &verified).unwrap_err();

        assert!(err.to_string().contains("does not match signing identity"));
    }

    const CREDENTIAL_URL: &str =
        "https://bundle-user:bundle-secret@github.com/other/repo?token=bundle-query";

    fn assert_without_credentials(error: &LpmError) {
        let message = error.to_string();
        for secret in ["bundle-user", "bundle-secret", "bundle-query"] {
            assert!(!message.contains(secret), "{message}");
        }
    }

    #[test]
    fn unsupported_bundle_metadata_names_the_field_and_accepted_values_without_the_value() {
        let statement = statement_with_subject("pkg:npm/pkg@1.0.0", "abc123");
        let mut bundle = bundle_with_statement(&statement);
        bundle["mediaType"] = serde_json::json!(CREDENTIAL_URL);
        let media_type = validate_provenance_bundle_media_type(&bundle).unwrap_err();
        let mut bundle = bundle_with_statement(&statement);
        bundle["dsseEnvelope"]["payloadType"] = serde_json::json!(CREDENTIAL_URL);
        let payload_type = provenance_statement_from_bundle(&bundle).unwrap_err();
        let mut wrong_type = statement.clone();
        wrong_type["_type"] = serde_json::json!(CREDENTIAL_URL);
        let statement_type = validate_slsa_provenance_statement(&wrong_type).unwrap_err();
        let mut wrong_predicate = statement;
        wrong_predicate["predicateType"] = serde_json::json!(CREDENTIAL_URL);
        let predicate_type = validate_slsa_provenance_statement(&wrong_predicate).unwrap_err();

        for (error, field, accepted) in [
            (media_type, "mediaType", SIGSTORE_BUNDLE_V03_MEDIA_TYPE),
            (payload_type, "payloadType", IN_TOTO_PAYLOAD_TYPE),
            (statement_type, "_type", IN_TOTO_STATEMENT_V1),
            (predicate_type, "predicateType", SLSA_PROVENANCE_V1),
        ] {
            assert_without_credentials(&error);
            let message = error.to_string();
            assert!(
                message.contains(field) && message.contains(accepted),
                "{message}"
            );
            assert_eq!(error.error_code(), "provenance_signing");
        }
    }

    #[test]
    fn a_mismatched_workflow_repository_is_named_without_its_credentials() {
        let mut statement = statement_with_subject("pkg:npm/pkg@1.0.0", "abc123");
        statement["predicate"]["buildDefinition"]["externalParameters"]["workflow"]["repository"] =
            serde_json::json!(CREDENTIAL_URL);
        let verified = crate::sigstore_verify::VerifiedProvenance {
            snapshot: lpm_workspace::ProvenanceSnapshot {
                present: true,
                publisher: Some("github:owner/repo".into()),
                workflow_path: Some(".github/workflows/publish.yml".into()),
                workflow_ref: Some("refs/heads/main".into()),
                attestation_cert_sha256: Some("sha256-test".into()),
            },
            build: Default::default(),
            statement: statement.clone(),
            signed_at: std::time::SystemTime::UNIX_EPOCH,
            leaf_cert_sha256: "sha256-test".into(),
            log_id: "log".into(),
            log_index: 1,
        };

        let error = validate_identity_matches_predicate(&statement, &verified).unwrap_err();

        assert_without_credentials(&error);
        let message = error.to_string();
        assert!(
            message.contains("https://github.com/other/repo")
                && message.contains("does not match signing identity"),
            "{message}"
        );
    }

    #[test]
    fn validate_identity_matches_predicate_rejects_an_unrecognized_signer() {
        let statement = slsa_v0_2_statement_with_subject("pkg:npm/pkg@1.0.0", "abc123");
        let verified = crate::sigstore_verify::VerifiedProvenance {
            snapshot: lpm_workspace::ProvenanceSnapshot {
                present: true,
                publisher: None,
                workflow_path: None,
                workflow_ref: None,
                attestation_cert_sha256: Some("sha256-test".into()),
            },
            build: Default::default(),
            statement: statement.clone(),
            signed_at: std::time::SystemTime::UNIX_EPOCH,
            leaf_cert_sha256: "sha256-test".into(),
            log_id: "log".into(),
            log_index: 1,
        };

        let error = validate_identity_matches_predicate(&statement, &verified)
            .expect_err("an identity that cannot be bound to the statement must fail closed");

        assert!(error.to_string().contains("signing identity"));
    }

    #[tokio::test]
    async fn load_provenance_file_rejects_oversized_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("too-large.sigstore");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(PROVENANCE_FILE_MAX_BYTES + 1).unwrap();

        let err = load_provenance_file(&path).await.unwrap_err();

        assert!(err.to_string().contains("too large"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn load_provenance_file_rejects_special_file() {
        let err = load_provenance_file(Path::new("/dev/null"))
            .await
            .unwrap_err();

        assert!(err.to_string().contains("regular file"));
    }

    #[cfg(unix)]
    #[test]
    fn open_provenance_file_rejects_a_linked_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("external.sigstore");
        let selected = dir.path().join("selected.sigstore");
        std::fs::write(&target, b"external bytes").unwrap();
        std::os::unix::fs::symlink(&target, &selected).unwrap();

        let error = open_provenance_file(&selected)
            .expect_err("the selected provenance leaf must not be followed");

        assert_ne!(error.to_string(), "");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn load_provenance_file_rejects_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bundle.sigstore");
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_path` is a NUL-terminated path owned by this test, and mkfifo
        // only observes the pointer for the duration of the call.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo must create the test fifo");

        let err = load_provenance_file(&path).await.unwrap_err();

        assert!(err.to_string().contains("regular file"));
    }

    #[tokio::test]
    async fn prepare_npm_target_artifact_rejects_file_provenance_subject_mismatch() {
        let tarball_data = std::sync::Arc::new(b"fake-tarball".to_vec());
        let final_hashes = std::sync::Arc::new(crate::commands::publish_common::compute_hashes(
            &tarball_data,
        ));
        let sha512_hex = integrity_to_sha512_hex(&final_hashes.integrity);
        let file = LoadedProvenanceFile {
            attachment: NpmProvenanceAttachment {
                media_type: sigstore::SIGSTORE_BUNDLE_MEDIA_TYPE.into(),
                data: "{}".into(),
            },
            statement: statement_with_subject("pkg:npm/other@1.0.0", &sha512_hex),
        };
        let provenance = ResolvedProvenance::File(file);

        let err = prepare_npm_target_artifact(NpmTargetArtifactInput {
            npm_name: "pkg",
            version: "1.0.0",
            base_version_data: &serde_json::json!({"name": "pkg", "version": "1.0.0"}),
            source_bin_string: None,
            final_tarball_hashes: final_hashes,
            provenance_context: Some(&provenance),
            target_label: "npm",
            json_output: true,
        })
        .await
        .unwrap_err();

        assert!(err.to_string().contains("does not match package"));
    }

    #[tokio::test]
    async fn prepare_npm_target_artifact_strips_build_metadata_for_provenance_and_version_data() {
        let tarball_data = std::sync::Arc::new(b"fake-tarball".to_vec());
        let final_hashes = std::sync::Arc::new(crate::commands::publish_common::compute_hashes(
            &tarball_data,
        ));
        let sha512_hex = integrity_to_sha512_hex(&final_hashes.integrity);
        let file = LoadedProvenanceFile {
            attachment: NpmProvenanceAttachment {
                media_type: sigstore::SIGSTORE_BUNDLE_MEDIA_TYPE.into(),
                data: "{}".into(),
            },
            statement: statement_with_subject("pkg:npm/%40acme/meta-pkg@1.0.0", &sha512_hex),
        };
        let provenance = ResolvedProvenance::File(file);

        let source_pkg = serde_json::json!({
            "name": "source-pkg",
            "version": "1.0.0+build.5",
            "bin": "./cli.js",
        });
        let base_version_data = crate::commands::publish::build_publish_version_data(
            &source_pkg,
            "source-pkg",
            "1.0.0+build.5",
            None,
            &final_hashes,
            &[],
        );
        assert_eq!(
            base_version_data["bin"],
            serde_json::json!({"source-pkg": "cli.js"}),
            "precondition: base version_data expanded bin using source name"
        );

        let artifact = prepare_npm_target_artifact(NpmTargetArtifactInput {
            npm_name: "@acme/meta-pkg",
            version: "1.0.0+build.5",
            base_version_data: &base_version_data,
            source_bin_string: source_pkg.get("bin").and_then(serde_json::Value::as_str),
            final_tarball_hashes: final_hashes,
            provenance_context: Some(&provenance),
            target_label: "npm",
            json_output: true,
        })
        .await
        .expect("supplied provenance with stripped build metadata must match");

        assert_eq!(artifact.version_data["version"], "1.0.0");
        assert_eq!(artifact.version_data["_id"], "@acme/meta-pkg@1.0.0");
        assert_eq!(
            artifact.version_data["bin"],
            serde_json::json!({"meta-pkg": "cli.js"})
        );

        let stripped =
            crate::commands::publish_common::strip_semver_build_metadata("1.0.0+build.5");
        let slsa = provenance::build_slsa_statement(
            &provenance::CiEnvironment::GitHubActions,
            "@acme/meta-pkg",
            stripped,
            &sha512_hex,
        );
        assert_eq!(slsa["subject"][0]["name"], "pkg:npm/%40acme/meta-pkg@1.0.0");
    }
}
