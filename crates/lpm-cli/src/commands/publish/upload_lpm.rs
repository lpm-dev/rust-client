use super::swift::extract_swift_metadata;
use crate::commands::publish_common::{self, TarballFile};
use crate::install_ui;
use crate::prompt::PromptResultExt as _;
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use serde::ser::{SerializeMap as _, SerializeSeq as _};
use std::io::Write as _;

/// The commands an lpm.dev publish's second-factor errors name.
pub(super) const PUBLISH_COMMAND: &str = "lpm publish";
pub(super) const RELEASE_PUBLISH_COMMAND: &str = "lpm release publish";

/// Why lpm.dev's second factor couldn't be settled.
pub(super) enum OtpFailure {
    /// The account couldn't be read, as while the Registry is unavailable,
    /// which a later try may get past.
    AccountUnread(LpmError),
    /// A malformed `--otp`, a token lpm.dev refuses, or a code `--json`
    /// can't ask for, which no retry gets past.
    Final(LpmError),
}

impl From<OtpFailure> for LpmError {
    fn from(failure: OtpFailure) -> Self {
        match failure {
            OtpFailure::AccountUnread(error) | OtpFailure::Final(error) => error,
        }
    }
}

/// Whether whoami's failure is lpm.dev refusing the token, which a retry
/// with it won't get past.
fn refuses_the_token(error: &LpmError) -> bool {
    error.is_forbidden()
        || error.http_status() == Some(401)
        || matches!(
            error,
            LpmError::AuthRequired
                | LpmError::SessionExpired
                | LpmError::EnvTokenRejected
                | LpmError::UnsupportedAuthSource { .. }
        )
}

/// The second factor an lpm.dev publish sends.
pub(super) enum LpmSecondFactor {
    /// The account has no 2FA and no code was given.
    None,
    /// The code `--otp` gave, checked.
    Code(String),
    /// A code to ask for just before the publish request, so a long upload
    /// doesn't outlast it.
    Ask,
    /// The account has a passkey, which the terminal can't confirm: the
    /// publish goes without a code, and the user approves it in the browser
    /// when lpm.dev asks.
    Browser,
}

impl LpmSecondFactor {
    /// The code to send, asking for it now if it's one to ask for.
    pub(super) fn code(self) -> Result<Option<String>, LpmError> {
        match self {
            Self::None | Self::Browser => Ok(None),
            Self::Code(code) => Ok(Some(code)),
            Self::Ask => {
                install_ui::settle_spinner();
                cliclack::input("Enter 2FA code")
                    .validate(|input: &String| {
                        if is_valid_otp(input) {
                            Ok(())
                        } else {
                            Err("Must be a 6-digit code")
                        }
                    })
                    .interact()
                    .map_prompt_err(LpmError::Io)
                    .map(Some)
            }
        }
    }
}

/// The second factor an lpm.dev publish sends: `provided_otp`, checked, and
/// refused from an account whose only second factor is a passkey; for an
/// account with a passkey, a browser approval; or, for an account with an
/// authenticator app, a code to ask for. `--json` can do neither of the last
/// two. Reads the account through whoami, which also checks the token.
/// `command` is the command its errors name.
pub(super) async fn lpm_second_factor(
    client: &RegistryClient,
    provided_otp: Option<&str>,
    json_output: bool,
    whoami_cache: Option<&tokio::sync::OnceCell<lpm_registry::WhoamiResponse>>,
    command: &'static str,
) -> Result<LpmSecondFactor, OtpFailure> {
    if provided_otp.is_some_and(|code| !is_valid_otp(code)) {
        return Err(OtpFailure::Final(LpmError::OtpInvalid { command }));
    }
    let second_factors =
        |account: &lpm_registry::WhoamiResponse| (account.mfa_enabled, account.passkey_enabled);
    let whoami = match whoami_cache {
        Some(cache) => cache
            .get_or_try_init(|| client.whoami())
            .await
            .map(second_factors),
        None => client
            .whoami()
            .await
            .map(|account| second_factors(&account)),
    };
    let (mfa_enabled, passkey_enabled) = match whoami {
        Ok(second_factors) => second_factors,
        Err(error) => {
            return Err(if refuses_the_token(&error) {
                OtpFailure::Final(error)
            } else {
                OtpFailure::AccountUnread(error)
            });
        }
    };

    let authenticator = mfa_enabled == Some(true);
    let passkey = passkey_enabled == Some(true);
    if let Some(code) = provided_otp {
        // lpm.dev ignores a code from an account without an authenticator
        // and asks for a browser approval at the upload, after the other
        // targets have published.
        if passkey && !authenticator {
            return Err(OtpFailure::Final(LpmError::Registry(
                "--otp needs an authenticator app, and this account has none — it approves publishes in the browser with its passkey; run without --otp".into(),
            )));
        }
        return Ok(LpmSecondFactor::Code(code.to_owned()));
    }
    if passkey {
        if json_output {
            return Err(OtpFailure::Final(LpmError::BrowserApprovalUnavailable {
                action: command.into(),
                help: if authenticator {
                    "Pass `--otp <CODE>`, approve in the browser by running without `--json`, or use trusted publishing."
                } else {
                    "This account approves publishes in the browser with its passkey; run without `--json`, or use trusted publishing."
                },
            }));
        }
        return Ok(LpmSecondFactor::Browser);
    }
    if !authenticator {
        return Ok(LpmSecondFactor::None);
    }
    if json_output {
        return Err(OtpFailure::Final(LpmError::OtpRequired {
            command,
            help: "Pass a fresh 6-digit authenticator code with `--otp <CODE>`, or use trusted publishing.",
        }));
    }
    Ok(LpmSecondFactor::Ask)
}

/// Publish to the LPM registry (existing behavior). `command` is the
/// command its second-factor errors name.
#[allow(clippy::too_many_arguments)]
pub(super) async fn publish_to_lpm(
    client: &RegistryClient,
    body: LpmPublishBody<'_>,
    tarball_data: &std::sync::Arc<Vec<u8>>,
    provided_otp: Option<&str>,
    json_output: bool,
    whoami_cache: Option<&tokio::sync::OnceCell<lpm_registry::WhoamiResponse>>,
    command: &'static str,
) -> Result<serde_json::Value, LpmError> {
    // Credentials must not travel over plain HTTP for LPM publish.
    let registry_url = client.base_url();
    if !lpm_publish_transport_is_allowed(registry_url) {
        return Err(LpmError::Publish(format!(
            "refusing to publish over HTTP to {} — credentials require HTTPS",
            install_ui::safe_url_origin(registry_url)
        )));
    }

    // Make non-default LPM registry targets visible in human output.
    if !lpm_publish_registry_is_default_or_loopback(registry_url) && !json_output {
        install_ui::detail("");
        install_ui::warn_line(crate::install_ui::terminal_line!(
            "Publishing to non-default registry: {}",
            install_ui::url(&install_ui::safe_url_origin(registry_url))
        ));
    }

    let second_factor =
        lpm_second_factor(client, provided_otp, json_output, whoami_cache, command).await?;

    let published_integrity = body
        .version_data
        .get("dist")
        .and_then(|dist| dist.get("integrity"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            LpmError::Internal("prepared publish metadata is missing dist.integrity".into())
        })?;

    // The tarball goes to storage first and the publish names its upload,
    // so lpm.dev's limit on a request's body bounds only the metadata. A
    // registry that takes no uploads gets the tarball inline, as before.
    let uploaded;
    let inline;
    let payload = match client
        .create_publish_upload(
            body.name,
            body.version,
            tarball_data.len() as u64,
            published_integrity,
        )
        .await?
    {
        Some(upload) => {
            if !upload.stored {
                client.upload_publish_tarball(&upload, tarball_data).await?;
            }
            uploaded = lpm_http::ReplayableRequestBody::from_bytes(
                body.payload(&upload.id, tarball_data.len())?,
            );
            &uploaded
        }
        None => {
            inline = body.inline_body(tarball_data)?;
            let max = publish_common::MAX_LPM_REGISTRY_BODY_BYTES;
            if inline.len() > max {
                return Err(LpmError::Publish(format!(
                    "{} doesn't take tarball uploads, and a publish request carrying the tarball would be {} (max {})",
                    install_ui::safe_url_origin(registry_url),
                    lpm_common::format_bytes_past(inline.len()),
                    lpm_common::format_bytes(max),
                )));
            }
            inline.replayable()
        }
    };
    let otp_code = second_factor.code()?;

    let encoded_name = urlencoding::encode(body.name);
    match client
        .publish_package(
            &encoded_name,
            body.version,
            published_integrity,
            payload,
            otp_code.as_deref(),
            tarball_data.len(),
        )
        .await
    {
        Err(LpmError::BrowserApprovalRequired {
            auth_url, done_url, ..
        }) if !json_output => {
            let token = crate::commands::web_auth::complete_lpm_browser_approval(
                client,
                &auth_url,
                &done_url,
                registry_url,
                &format!(
                    "publish {}@{}",
                    lpm_common::sanitize_terminal_inline(body.name),
                    lpm_common::sanitize_terminal_inline(body.version)
                ),
            )
            .await?;
            client
                .publish_approved_package(
                    &encoded_name,
                    body.version,
                    published_integrity,
                    payload,
                    &token,
                    tarball_data.len(),
                )
                .await
        }
        result => result,
    }
}

/// The length of an upload's id, which the Registry gives as a UUID.
const UPLOAD_ID_LEN: usize = 36;

/// What an lpm.dev publish request carries, but its tarball.
pub(super) struct LpmPublishBody<'a> {
    pub(super) name: &'a str,
    pub(super) version: &'a str,
    pub(super) readme: Option<&'a str>,
    pub(super) version_data: &'a serde_json::Value,
    pub(super) tarball_files: &'a [TarballFile],
    pub(super) package_json_size_override: Option<u64>,
    pub(super) lpm_config: Option<&'a serde_json::Value>,
    pub(super) detected_ecosystem: &'a str,
    pub(super) swift_manifest: Option<&'a serde_json::Value>,
}

impl LpmPublishBody<'_> {
    /// The request's JSON, naming the upload `upload_id` of a tarball of
    /// `tarball_len` bytes.
    fn payload(&self, upload_id: &str, tarball_len: usize) -> Result<Vec<u8>, LpmError> {
        self.json(LpmAttachment::Uploaded(LpmUploadedAttachment {
            content_type: "application/gzip",
            length: tarball_len,
            upload_id,
        }))
    }

    /// The request carrying `tarball` inline in base64, for a registry that
    /// takes no uploads.
    fn inline_body(
        &self,
        tarball: &std::sync::Arc<Vec<u8>>,
    ) -> Result<publish_common::PreparedPublishBody, LpmError> {
        publish_common::prepare_base64_json_publish_body(
            self.json(LpmAttachment::InlineData)?,
            tarball,
        )
    }

    fn json(&self, attachment: LpmAttachment<'_>) -> Result<Vec<u8>, LpmError> {
        let tarball_key = format!(
            "{}-{}.tgz",
            self.name.replace('/', "-").replace('@', ""),
            self.version
        );
        let swift_metadata = self.swift_manifest.map(extract_swift_metadata);
        let version_object = self.version_data.as_object().ok_or_else(|| {
            LpmError::Internal("prepared publish version metadata must be a JSON object".into())
        })?;
        let pack_metadata =
            LpmPackMetadata::new(self.tarball_files, self.package_json_size_override);
        let lpm_version = LpmVersionPayload {
            base: version_object,
            pack_metadata: &pack_metadata,
            lpm_config: self.lpm_config,
            detected_ecosystem: self.detected_ecosystem,
            swift_metadata: swift_metadata.as_ref(),
        };
        build_lpm_publish_payload(LpmPublishPayload {
            name: self.name,
            version: self.version,
            readme: self.readme,
            detected_ecosystem: self.detected_ecosystem,
            lpm_version: &lpm_version,
            tarball_key: &tarball_key,
            attachment,
        })
    }

    /// The length of the request `publish_to_lpm` sends for a tarball of
    /// `tarball_len` bytes, known before its upload opens.
    pub(super) fn len_with(&self, tarball_len: usize) -> Result<u64, LpmError> {
        let placeholder = "0".repeat(UPLOAD_ID_LEN);
        Ok(self.payload(&placeholder, tarball_len)?.len() as u64)
    }
}

struct LpmPackMetadata<'a> {
    files: &'a [TarballFile],
    package_json_size_override: Option<u64>,
    unpacked_size: u64,
}

impl<'a> LpmPackMetadata<'a> {
    fn new(files: &'a [TarballFile], package_json_size_override: Option<u64>) -> Self {
        let unpacked_size = files.iter().fold(0_u64, |total, file| {
            total.saturating_add(packed_file_size(file, package_json_size_override))
        });
        Self {
            files,
            package_json_size_override,
            unpacked_size,
        }
    }
}

impl serde::Serialize for LpmPackMetadata<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut map = serializer.serialize_map(Some(3))?;
        map.serialize_entry(
            "files",
            &LpmPackFiles {
                files: self.files,
                package_json_size_override: self.package_json_size_override,
            },
        )?;
        map.serialize_entry("unpackedSize", &self.unpacked_size)?;
        map.serialize_entry("fileCount", &self.files.len())?;
        map.end()
    }
}

struct LpmPackFiles<'a> {
    files: &'a [TarballFile],
    package_json_size_override: Option<u64>,
}

impl serde::Serialize for LpmPackFiles<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.files.len()))?;
        for file in self.files {
            sequence.serialize_element(&LpmPackFile {
                path: &file.path,
                size: packed_file_size(file, self.package_json_size_override),
            })?;
        }
        sequence.end()
    }
}

#[derive(serde::Serialize)]
struct LpmPackFile<'a> {
    path: &'a str,
    size: u64,
}

fn packed_file_size(file: &TarballFile, package_json_size_override: Option<u64>) -> u64 {
    if file.path == "package.json" {
        package_json_size_override.unwrap_or(file.size)
    } else {
        file.size
    }
}

struct LpmVersionPayload<'a> {
    base: &'a serde_json::Map<String, serde_json::Value>,
    pack_metadata: &'a LpmPackMetadata<'a>,
    lpm_config: Option<&'a serde_json::Value>,
    detected_ecosystem: &'a str,
    swift_metadata: Option<&'a serde_json::Value>,
}

impl LpmVersionPayload<'_> {
    fn replaces(&self, key: &str) -> bool {
        // LPM.dev Registry runs the quality checks itself; a quality report
        // in version metadata is never sent.
        matches!(key, "_npmPackMeta" | "_qualityChecks" | "_qualityMeta")
            || self.lpm_config.is_some() && key == "_lpmConfig"
            || self.detected_ecosystem != "js" && key == "_ecosystem"
            || self.swift_metadata.is_some() && key == "_swiftManifest"
    }
}

impl serde::Serialize for LpmVersionPayload<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let replaced = self.base.keys().filter(|key| self.replaces(key)).count();
        let additions = 1
            + usize::from(self.lpm_config.is_some())
            + usize::from(self.detected_ecosystem != "js")
            + usize::from(self.swift_metadata.is_some());
        let mut map = serializer.serialize_map(Some(
            self.base
                .len()
                .saturating_sub(replaced)
                .saturating_add(additions),
        ))?;
        for (key, value) in self.base {
            if !self.replaces(key) {
                map.serialize_entry(key, value)?;
            }
        }
        map.serialize_entry("_npmPackMeta", self.pack_metadata)?;
        if let Some(config) = self.lpm_config {
            map.serialize_entry("_lpmConfig", config)?;
        }
        if self.detected_ecosystem != "js" {
            map.serialize_entry("_ecosystem", self.detected_ecosystem)?;
        }
        if let Some(metadata) = self.swift_metadata {
            map.serialize_entry("_swiftManifest", metadata)?;
        }
        map.end()
    }
}

struct LpmPublishPayload<'a> {
    name: &'a str,
    version: &'a str,
    readme: Option<&'a str>,
    detected_ecosystem: &'a str,
    lpm_version: &'a LpmVersionPayload<'a>,
    tarball_key: &'a str,
    attachment: LpmAttachment<'a>,
}

/// The publish's attachment.
enum LpmAttachment<'a> {
    /// The tarball's upload in place of its data.
    Uploaded(LpmUploadedAttachment<'a>),
    /// The tarball's data, which the JSON stops at the start of, for the
    /// body to stream its base64 and close.
    InlineData,
}

#[derive(serde::Serialize)]
struct LpmUploadedAttachment<'a> {
    content_type: &'a str,
    length: usize,
    upload_id: &'a str,
}

struct LpmVersions<'a> {
    version: &'a str,
    payload: &'a LpmVersionPayload<'a>,
}

impl serde::Serialize for LpmVersions<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry(self.version, self.payload)?;
        map.end()
    }
}

fn build_lpm_publish_payload(input: LpmPublishPayload<'_>) -> Result<Vec<u8>, LpmError> {
    let mut payload = Vec::with_capacity(64 * 1024);
    payload.write_all(b"{").map_err(LpmError::Io)?;
    write_lpm_json_member(&mut payload, "_id", input.name, true)?;
    write_lpm_json_member(&mut payload, "name", input.name, false)?;
    write_lpm_json_member(
        &mut payload,
        "description",
        input
            .lpm_version
            .base
            .get("description")
            .unwrap_or(&serde_json::Value::Null),
        false,
    )?;
    write_lpm_json_member(&mut payload, "readme", &input.readme, false)?;
    write_lpm_json_member(&mut payload, "_ecosystem", input.detected_ecosystem, false)?;
    write_lpm_json_member(
        &mut payload,
        "dist-tags",
        &serde_json::json!({"latest": input.version}),
        false,
    )?;
    write_lpm_json_member(
        &mut payload,
        "versions",
        &LpmVersions {
            version: input.version,
            payload: input.lpm_version,
        },
        false,
    )?;
    payload
        .write_all(b",\"_attachments\":{")
        .map_err(LpmError::Io)?;
    serde_json::to_writer(&mut payload, input.tarball_key).map_err(publish_serialization_error)?;
    payload.write_all(b":").map_err(LpmError::Io)?;
    match &input.attachment {
        LpmAttachment::Uploaded(attachment) => {
            serde_json::to_writer(&mut payload, attachment).map_err(publish_serialization_error)?;
            payload.write_all(b"}}").map_err(LpmError::Io)?;
        }
        LpmAttachment::InlineData => payload
            .write_all(b"{\"content_type\":\"application/gzip\",\"data\":\"")
            .map_err(LpmError::Io)?,
    }
    Ok(payload)
}

fn write_lpm_json_member<T: serde::Serialize + ?Sized>(
    writer: &mut Vec<u8>,
    key: &str,
    value: &T,
    first: bool,
) -> Result<(), LpmError> {
    if !first {
        writer.write_all(b",").map_err(LpmError::Io)?;
    }
    serde_json::to_writer(&mut *writer, key).map_err(publish_serialization_error)?;
    writer.write_all(b":").map_err(LpmError::Io)?;
    serde_json::to_writer(writer, value).map_err(publish_serialization_error)
}

fn publish_serialization_error(error: serde_json::Error) -> LpmError {
    LpmError::Internal(format!("failed to serialize publish payload: {error}"))
}

fn lpm_publish_transport_is_allowed(registry_url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(registry_url) else {
        return false;
    };
    parsed.scheme() == "https"
        || (parsed.scheme() == "http" && lpm_publish_registry_host_is_loopback(&parsed))
}

fn lpm_publish_registry_is_default_or_loopback(registry_url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(registry_url) else {
        return false;
    };
    let is_default = parsed.scheme() == "https"
        && parsed
            .host_str()
            .is_some_and(|host| host.eq_ignore_ascii_case("lpm.dev"))
        && parsed.port_or_known_default() == Some(443);
    is_default || lpm_publish_registry_host_is_loopback(&parsed)
}

fn lpm_publish_registry_host_is_loopback(registry_url: &reqwest::Url) -> bool {
    registry_url
        .host_str()
        .is_some_and(lpm_common::is_loopback_host)
}

fn is_valid_otp(value: &str) -> bool {
    value.len() == 6 && value.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::{
        LpmError, LpmPackMetadata, LpmPublishBody, LpmSecondFactor, LpmVersionPayload, OtpFailure,
        PUBLISH_COMMAND, RegistryClient, is_valid_otp, lpm_publish_transport_is_allowed,
        lpm_second_factor, publish_to_lpm,
    };

    #[test]
    fn lpm_publish_payload_names_the_upload_in_place_of_the_tarball() {
        let version_data = serde_json::json!({
            "name": "@lpm.dev/owner.pkg",
            "version": "1.0.0",
            "dist": { "integrity": "sha512-abc" },
        });
        let files = [crate::commands::publish_common::TarballFile {
            path: "package.json".into(),
            size: 10,
        }];
        let body = LpmPublishBody {
            name: "@lpm.dev/owner.pkg",
            version: "1.0.0",
            readme: Some("# Pkg"),
            version_data: &version_data,
            tarball_files: &files,
            package_json_size_override: None,
            lpm_config: None,
            detected_ecosystem: "js",
            swift_manifest: None,
        };
        let upload_id = "11111111-1111-4111-8111-111111111111";

        let bytes = body.payload(upload_id, 4096).unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

        assert_eq!(
            payload["_attachments"],
            serde_json::json!({
                "lpm.dev-owner.pkg-1.0.0.tgz": {
                    "content_type": "application/gzip",
                    "length": 4096,
                    "upload_id": upload_id,
                }
            })
        );
        assert_eq!(
            payload["versions"]["1.0.0"]["dist"]["integrity"],
            "sha512-abc"
        );
        assert_eq!(body.len_with(4096).unwrap(), bytes.len() as u64);
    }

    #[test]
    fn lpm_pack_metadata_serializes_borrowed_files_with_the_manifest_size_override() {
        let base = serde_json::json!({
            "name": "borrowed-pack-metadata",
            "version": "1.0.0",
        });
        let files = [
            crate::commands::publish_common::TarballFile {
                path: "package.json".into(),
                size: 10,
            },
            crate::commands::publish_common::TarballFile {
                path: "index.js".into(),
                size: 20,
            },
        ];
        let pack_metadata = LpmPackMetadata::new(&files, Some(12));
        let version = LpmVersionPayload {
            base: base.as_object().unwrap(),
            pack_metadata: &pack_metadata,
            lpm_config: None,
            detected_ecosystem: "js",
            swift_metadata: None,
        };

        let serialized = serde_json::to_value(version).unwrap();

        assert_eq!(
            serialized["_npmPackMeta"],
            serde_json::json!({
                "files": [
                    {"path": "package.json", "size": 12},
                    {"path": "index.js", "size": 20},
                ],
                "unpackedSize": 32,
                "fileCount": 2,
            }),
        );
        assert!(base.get("_npmPackMeta").is_none());
    }

    #[test]
    fn lpm_publish_transport_rejects_hosts_with_a_loopback_name_prefix() {
        assert!(!lpm_publish_transport_is_allowed(
            "http://localhost.attacker.example"
        ));
        assert!(!lpm_publish_transport_is_allowed(
            "http://127.0.0.1.attacker.example"
        ));
        assert!(!lpm_publish_transport_is_allowed(
            "http://127.0.0.1@attacker.example"
        ));
    }

    #[test]
    fn lpm_publish_transport_allows_https_and_exact_loopback_http_origins() {
        for registry in [
            "https://registry.example.test",
            "http://localhost:4873",
            "http://127.0.0.1:4873",
            "http://[::1]:4873",
        ] {
            assert!(
                lpm_publish_transport_is_allowed(registry),
                "unexpected rejected registry: {registry}"
            );
        }
    }

    fn whoami_with_mfa(mfa_enabled: bool) -> tokio::sync::OnceCell<lpm_registry::WhoamiResponse> {
        tokio::sync::OnceCell::new_with(Some(
            serde_json::from_value(serde_json::json!({ "mfa_enabled": mfa_enabled })).unwrap(),
        ))
    }

    #[tokio::test]
    async fn lpm_second_factor_leaves_a_2fa_code_to_ask_for_at_the_publish_request() {
        let whoami = whoami_with_mfa(true);

        let factor = lpm_second_factor(
            &RegistryClient::new(),
            None,
            false,
            Some(&whoami),
            PUBLISH_COMMAND,
        )
        .await;

        assert!(matches!(factor, Ok(LpmSecondFactor::Ask)));
    }

    #[tokio::test]
    async fn lpm_second_factor_sends_a_given_code_or_none_without_2fa() {
        let with_2fa = whoami_with_mfa(true);
        let without_2fa = whoami_with_mfa(false);
        let client = RegistryClient::new();

        let given = lpm_second_factor(
            &client,
            Some("123456"),
            true,
            Some(&with_2fa),
            PUBLISH_COMMAND,
        )
        .await;
        let none =
            lpm_second_factor(&client, None, true, Some(&without_2fa), PUBLISH_COMMAND).await;

        assert!(matches!(given, Ok(LpmSecondFactor::Code(code)) if code == "123456"));
        assert!(matches!(none, Ok(LpmSecondFactor::None)));
    }

    fn whoami_with(
        mfa_enabled: bool,
        passkey_enabled: bool,
    ) -> tokio::sync::OnceCell<lpm_registry::WhoamiResponse> {
        tokio::sync::OnceCell::new_with(Some(
            serde_json::from_value(serde_json::json!({
                "mfa_enabled": mfa_enabled,
                "passkey_enabled": passkey_enabled,
            }))
            .unwrap(),
        ))
    }

    #[tokio::test]
    async fn lpm_second_factor_approves_a_passkey_account_in_the_browser() {
        for mfa_enabled in [false, true] {
            let whoami = whoami_with(mfa_enabled, true);

            let factor = lpm_second_factor(
                &RegistryClient::new(),
                None,
                false,
                Some(&whoami),
                PUBLISH_COMMAND,
            )
            .await;

            assert!(matches!(factor, Ok(LpmSecondFactor::Browser)));
        }
    }

    #[tokio::test]
    async fn lpm_second_factor_sends_a_given_code_from_a_passkey_account() {
        let whoami = whoami_with(true, true);

        let factor = lpm_second_factor(
            &RegistryClient::new(),
            Some("123456"),
            true,
            Some(&whoami),
            PUBLISH_COMMAND,
        )
        .await;

        assert!(matches!(factor, Ok(LpmSecondFactor::Code(code)) if code == "123456"));
    }

    #[tokio::test]
    async fn lpm_second_factor_refuses_a_code_from_an_account_with_only_a_passkey() {
        for json_output in [false, true] {
            let whoami = whoami_with(false, true);

            let factor = lpm_second_factor(
                &RegistryClient::new(),
                Some("123456"),
                json_output,
                Some(&whoami),
                PUBLISH_COMMAND,
            )
            .await;

            assert!(matches!(
                factor,
                Err(OtpFailure::Final(error)) if error.to_string().contains("--otp needs an authenticator app")
            ));
        }
    }

    #[tokio::test]
    async fn lpm_second_factor_refuses_json_output_for_a_passkey_account() {
        let whoami = whoami_with(false, true);

        let factor = lpm_second_factor(
            &RegistryClient::new(),
            None,
            true,
            Some(&whoami),
            PUBLISH_COMMAND,
        )
        .await;

        let Err(OtpFailure::Final(error)) = factor else {
            panic!("a passkey account's publish needs a browser approval --json can't wait for");
        };
        assert_eq!(error.error_code(), "browser_approval_required");
        assert!(matches!(
            error,
            LpmError::BrowserApprovalUnavailable { help, .. }
                if help.contains("approves publishes in the browser") && !help.contains("--otp")
        ));
    }

    #[tokio::test]
    async fn lpm_second_factor_offers_a_code_to_json_output_for_an_account_with_both_factors() {
        let whoami = whoami_with(true, true);

        let factor = lpm_second_factor(
            &RegistryClient::new(),
            None,
            true,
            Some(&whoami),
            PUBLISH_COMMAND,
        )
        .await;

        assert!(matches!(
            factor,
            Err(OtpFailure::Final(LpmError::BrowserApprovalUnavailable { help, .. }))
                if help.contains("--otp <CODE>")
        ));
    }

    #[tokio::test]
    async fn lpm_second_factor_reports_a_malformed_code_as_an_invalid_one_time_password() {
        let factor = lpm_second_factor(
            &RegistryClient::new(),
            Some("12345"),
            true,
            None,
            PUBLISH_COMMAND,
        )
        .await;

        assert!(matches!(
            factor,
            Err(OtpFailure::Final(LpmError::OtpInvalid {
                command: "lpm publish"
            }))
        ));
    }

    #[tokio::test]
    async fn publish_to_lpm_retries_with_the_token_of_a_browser_approval() {
        use wiremock::matchers::{header, header_exists, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let name = "@lpm.dev/acme.widgets";
        let encoded = format!("/api/registry/{}", urlencoding::encode(name));
        Mock::given(method("POST"))
            .and(path("/api/registry/-/package/uploads"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(encoded.as_str()))
            .and(header_exists("x-lpm-approval"))
            .and(header("x-lpm-approval", "approval-token"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "success": true })),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(encoded.as_str()))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "error": "Approve this publish in your browser with your passkey.",
                "code": "OTP_REQUIRED",
                "authUrl": format!("{}/cli/approve/approval-1", server.uri()),
                "doneUrl": format!("{}/done", server.uri()),
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/done"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "token": "approval-token" })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_token("session-token");
        let version_data = serde_json::json!({
            "name": name,
            "version": "1.0.0",
            "dist": { "integrity": "sha512-test" },
        });
        let body = LpmPublishBody {
            name,
            version: "1.0.0",
            readme: None,
            version_data: &version_data,
            tarball_files: &[],
            package_json_size_override: None,
            lpm_config: None,
            detected_ecosystem: "js",
            swift_manifest: None,
        };
        let whoami = whoami_with(false, true);

        let published = publish_to_lpm(
            &client,
            body,
            &std::sync::Arc::new(b"tarball".to_vec()),
            None,
            false,
            Some(&whoami),
            PUBLISH_COMMAND,
        )
        .await
        .expect("the approved publish succeeds");

        assert_eq!(published["success"], true);
        let puts = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|request| request.method.as_str() == "PUT")
            .count();
        assert_eq!(puts, 2);
    }

    #[tokio::test]
    async fn lpm_second_factor_refuses_json_output_that_would_need_a_code() {
        let whoami = whoami_with_mfa(true);

        let factor = lpm_second_factor(
            &RegistryClient::new(),
            None,
            true,
            Some(&whoami),
            PUBLISH_COMMAND,
        )
        .await;

        assert!(matches!(
            factor,
            Err(OtpFailure::Final(LpmError::OtpRequired { command: "lpm publish", help }))
                if help.contains("--otp <CODE>") && !help.contains("interactive terminal")
        ));
    }

    #[test]
    fn lpm_publish_otp_accepts_exactly_six_ascii_digits() {
        assert!(is_valid_otp("123456"));
    }

    #[test]
    fn lpm_publish_otp_rejects_invalid_codes() {
        for code in ["12345", "1234567", "１２３４５６", "12345a"] {
            assert!(!is_valid_otp(code), "unexpected valid OTP: {code}");
        }
    }
}
