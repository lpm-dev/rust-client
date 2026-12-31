use super::types::{PublishControl, PublishProject, PublishTarget};
use crate::commands::publish_common;
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
use lpm_common::LpmError;
use lpm_runner::lpm_json;
use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;

pub(super) const MAX_PUBLISH_TARBALL_BYTES: usize =
    publish_common::MAX_COMPRESSED_TARBALL_BYTES as usize;

pub(crate) struct PublishManifest {
    pub(crate) package_json_path: std::path::PathBuf,
    pub(crate) package_json_parent: Arc<cap_std::fs::Dir>,
    pub(crate) package_json_parent_identity: Arc<same_file::Handle>,
    pub(crate) package_json_content: String,
    pub(crate) lpm_json_content: Option<String>,
    pub(crate) lpm_json_override: Option<Vec<u8>>,
    pub(crate) env_schema_snapshot: Option<Arc<lpm_env_source::SchemaSnapshot>>,
    pub(crate) pkg_json: serde_json::Value,
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) publish_config: Option<lpm_json::PublishConfig>,
    /// `publish` in `lpm.json`, without `publishConfig`'s part of
    /// `publish_config`.
    lpm_json_publish_config: Option<lpm_json::PublishConfig>,
    pub(crate) publish_control: Option<PublishControl>,
}

impl PublishManifest {
    pub(crate) fn validate_named_project_root(&self) -> Result<(), LpmError> {
        validate_named_project_root(
            self.package_json_path
                .parent()
                .ok_or_else(|| publish_project_changed_error(&self.package_json_path))?,
            &self.package_json_parent_identity,
            &self.package_json_path,
        )
    }
}

pub(crate) struct PublishSource {
    project_dir: std::path::PathBuf,
    directory: Arc<cap_std::fs::Dir>,
    identity: Arc<same_file::Handle>,
}

impl PublishSource {
    pub(crate) fn open(project_dir: &Path) -> Result<Self, LpmError> {
        let selected =
            cap_std::fs::Dir::open_ambient_dir(project_dir, cap_std::ambient_authority())
                .map_err(LpmError::Io)?;
        let identity =
            same_file::Handle::from_file(selected.into_std_file()).map_err(LpmError::Io)?;
        let project_dir = project_dir.canonicalize().map_err(LpmError::Io)?;
        let directory = publish_common::open_tarball_source_root(&project_dir)?;
        let opened_identity = same_file::Handle::from_file(
            directory.try_clone().map_err(LpmError::Io)?.into_std_file(),
        )
        .map_err(LpmError::Io)?;
        if opened_identity != identity {
            return Err(publish_project_changed_error(
                &project_dir.join("package.json"),
            ));
        }
        Ok(Self {
            project_dir,
            directory: Arc::new(directory),
            identity: Arc::new(identity),
        })
    }

    pub(crate) fn from_open_directory(
        project_dir: std::path::PathBuf,
        directory: cap_std::fs::Dir,
    ) -> Result<Self, LpmError> {
        let identity = same_file::Handle::from_file(
            directory.try_clone().map_err(LpmError::Io)?.into_std_file(),
        )
        .map_err(LpmError::Io)?;
        Ok(Self {
            project_dir,
            directory: Arc::new(directory),
            identity: Arc::new(identity),
        })
    }

    pub(crate) fn project_dir(&self) -> &Path {
        &self.project_dir
    }

    pub(crate) fn try_clone_directory(&self) -> Result<cap_std::fs::Dir, LpmError> {
        self.directory.try_clone().map_err(LpmError::Io)
    }

    pub(crate) fn validate_named_project_root(&self) -> Result<(), LpmError> {
        validate_named_project_root(
            &self.project_dir,
            &self.identity,
            &self.project_dir.join("package.json"),
        )
    }
}

/// Keys of `lpm.json` that belong to the author's checkout and never ship:
/// the env's identity and the per-user sync checkpoints.
const AUTHOR_LOCAL_LPM_JSON_KEYS: [&str; 2] = ["vault", "vaultSync"];

/// The `lpm.json` a package ships, or `None` when the author's bytes ship as
/// they are: without [`AUTHOR_LOCAL_LPM_JSON_KEYS`], and with the resolved
/// `envSchema` when its fragments need resolving, so the package carries
/// its schema whichever files it ships. Other keys keep their values.
fn published_lpm_json(
    config: &lpm_json::LpmJsonConfig,
    content: &str,
) -> Result<Option<Vec<u8>>, LpmError> {
    let resolves_schema = config
        .env_schema_source
        .as_ref()
        .is_some_and(|source| source.requires_resolution());
    let mut root: std::collections::BTreeMap<String, Box<serde_json::value::RawValue>> =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(content))
            .map_err(|_| LpmError::Internal("env.invalid_definition".into()))?;
    let carries_local_keys = AUTHOR_LOCAL_LPM_JSON_KEYS
        .iter()
        .any(|key| root.contains_key(*key));
    if !resolves_schema && !carries_local_keys {
        return Ok(None);
    }
    for key in AUTHOR_LOCAL_LPM_JSON_KEYS {
        root.remove(key);
    }
    if resolves_schema && let Some(schema) = config.env_schema.as_ref() {
        let effective = lpm_env_source::schema_json(schema)
            .map_err(|error| LpmError::Publish(error.to_string()))?;
        root.insert(
            "envSchema".into(),
            serde_json::from_slice(&effective)
                .map_err(|_| LpmError::Internal("env.invalid_definition".into()))?,
        );
    }
    lpm_env_source::bounded_json(&root, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES as usize)
        .map(Some)
        .map_err(|error| LpmError::Publish(error.to_string()))
}

/// A bundled dependency's root `lpm.json` as a publish ships it: without
/// [`AUTHOR_LOCAL_LPM_JSON_KEYS`], or `None` when its bytes ship as they
/// are, as they do when it holds none of them or isn't the JSON object LPM
/// reads.
pub(crate) fn bundled_lpm_json(content: &[u8]) -> Result<Option<Vec<u8>>, LpmError> {
    let Ok(text) = std::str::from_utf8(content) else {
        return Ok(None);
    };
    let Ok(mut root) = serde_json::from_str::<
        std::collections::BTreeMap<String, Box<serde_json::value::RawValue>>,
    >(lpm_common::strip_utf8_bom_str(text)) else {
        return Ok(None);
    };
    if !AUTHOR_LOCAL_LPM_JSON_KEYS
        .iter()
        .any(|key| root.contains_key(*key))
    {
        return Ok(None);
    }
    for key in AUTHOR_LOCAL_LPM_JSON_KEYS {
        root.remove(key);
    }
    lpm_env_source::bounded_json(&root, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES as usize)
        .map(Some)
        .map_err(|error| LpmError::Publish(error.to_string()))
}

/// Why `lpm.json`'s `content` was refused, which its parser said as
/// `parse_error`. A value of the wrong type or shape is named by its field
/// and what the field takes instead, since the parser's message quotes the
/// value, which can be a URL with its credentials or a token.
pub(crate) fn lpm_json_refusal(content: &str, parse_error: String) -> String {
    let mut deserializer =
        serde_json::Deserializer::from_str(lpm_common::strip_utf8_bom_str(content));
    let Err(failure) =
        serde_path_to_error::deserialize::<_, lpm_json::LpmJsonConfig>(&mut deserializer)
    else {
        return parse_error;
    };
    let field = failure.path().to_string();
    let error = failure.inner();
    if error.classify() != serde_json::error::Category::Data
        || field == "envSchema"
        || field.starts_with("envSchema.")
    {
        return parse_error;
    }
    let field: String = field.chars().flat_map(char::escape_default).collect();
    format!(
        "invalid lpm.json data at {field} (line {}, column {}): {}",
        error.line(),
        error.column(),
        what_the_field_takes(&error.to_string())
    )
}

/// What serde's `message` about a refused value says its field takes, as
/// in `expected a sequence`, which quotes nothing from the document: the
/// value it refused comes before the last `, expected`.
fn what_the_field_takes(message: &str) -> &str {
    const NAMES_THE_VALUE: [&str; 4] = [
        "invalid type: ",
        "invalid value: ",
        "invalid length ",
        "unknown variant ",
    ];
    let message = message
        .rfind(" at line ")
        .map_or(message, |position| &message[..position]);
    if message.starts_with("missing field `") {
        return message;
    }
    NAMES_THE_VALUE
        .iter()
        .any(|prefix| message.starts_with(prefix))
        .then(|| message.rfind(", expected "))
        .flatten()
        .map_or("the value has the wrong type or shape", |position| {
            &message[position + 2..]
        })
}

/// The `lpm.json` a publish of the package in `package_dir` ships, or `None`
/// when it has none. `display_dir` names the directory in errors.
pub(crate) fn shipped_lpm_json(
    package_dir: &Arc<cap_std::fs::Dir>,
    display_dir: &Path,
) -> Result<Option<Vec<u8>>, LpmError> {
    let Some(content) = read_optional_publish_text(
        package_dir,
        Path::new("lpm.json"),
        &display_dir.join("lpm.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )?
    else {
        return Ok(None);
    };
    let config = lpm_json::parse_lpm_json_with_root(Arc::clone(package_dir), &content)
        .map_err(|error| LpmError::Publish(lpm_json_refusal(&content, error)))?;
    Ok(Some(
        published_lpm_json(&config, &content)?.unwrap_or_else(|| content.into_bytes()),
    ))
}

/// The registries a publish of the package in `package_dir` targets with
/// no target flags, from its `lpm.json` read as publishing reads it.
/// `display_dir` names the directory in errors.
pub(crate) fn configured_publish_targets(
    package_dir: &Arc<cap_std::fs::Dir>,
    display_dir: &Path,
) -> Result<Vec<PublishTarget>, LpmError> {
    let content = read_optional_publish_text(
        package_dir,
        Path::new("lpm.json"),
        &display_dir.join("lpm.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )?;
    let publish_config = content
        .as_deref()
        .map(|content| {
            lpm_json::parse_lpm_json_with_root(Arc::clone(package_dir), content)
                .map_err(|error| LpmError::Publish(lpm_json_refusal(content, error)))
        })
        .transpose()?
        .and_then(|config| config.publish);
    super::target::resolve_targets(false, false, false, false, None, publish_config.as_ref())
}

#[cfg(test)]
pub(crate) fn prepare_publish_project(
    project_dir: &Path,
    scan_secrets: bool,
) -> Result<PublishProject, LpmError> {
    prepare_publish_project_with_options(project_dir, scan_secrets, true, false)
}

pub(crate) fn prepare_publish_project_with_options(
    project_dir: &Path,
    scan_secrets: bool,
    targets_lpm: bool,
    allow_ts_exports: bool,
) -> Result<PublishProject, LpmError> {
    let manifest = select_publish_projection(read_publish_manifest(project_dir)?)?;
    let workspace = discover_workspace_for_publish(project_dir, &manifest)?;
    let artifact_root = manifest
        .package_json_path
        .parent()
        .ok_or_else(|| publish_project_changed_error(&manifest.package_json_path))?;
    let validation = crate::commands::skills::author::validate_publish_directory(
        &manifest.package_json_parent,
        artifact_root,
    )?;
    if !validation.security_issues.is_empty() {
        return Err(LpmError::Skills(
            "skills contain blocked security patterns".into(),
        ));
    }
    if !validation.errors.is_empty() {
        return Err(LpmError::Skills(format!(
            "skills validation failed: {}",
            validation.errors.join("; ")
        )));
    }
    prepare_publish_project_from_manifest_with_options(
        manifest,
        workspace.as_ref(),
        &validation.validated_files,
        scan_secrets,
        targets_lpm,
        allow_ts_exports,
    )
}

pub(super) fn discover_workspace_for_publish(
    _project_dir: &Path,
    manifest: &PublishManifest,
) -> Result<Option<lpm_workspace::Workspace>, LpmError> {
    if !publish_common::package_json_value_requires_workspace_projection(&manifest.pkg_json) {
        return Ok(None);
    }
    let (project_dir, project_handle) = match manifest.publish_control.as_ref() {
        Some(control) => (control.source_path.as_path(), control.source_dir.as_ref()),
        None => (
            manifest
                .package_json_path
                .parent()
                .ok_or_else(|| publish_project_changed_error(&manifest.package_json_path))?,
            manifest.package_json_parent.as_ref(),
        ),
    };
    let workspace_root =
        lpm_workspace::find_workspace_root_from_open_project(project_dir, project_handle)
            .map_err(|error| LpmError::Workspace(error.to_string()))?
            .ok_or_else(|| {
                LpmError::PackageJson(
                    "package.json uses workspace: or catalog: dependencies outside a workspace"
                        .to_string(),
                )
            })?;
    let workspace = lpm_workspace::discover_workspace_from_open_root(
        workspace_root.path(),
        workspace_root.directory(),
        project_dir,
    )
    .map_err(|error| LpmError::Workspace(error.to_string()))?;
    workspace.map_or_else(
        || {
            Err(LpmError::PackageJson(
                "package.json uses workspace: or catalog: dependencies outside a workspace"
                    .to_string(),
            ))
        },
        |workspace| Ok(Some(workspace)),
    )
}

pub(crate) fn read_publish_manifest(project_dir: &Path) -> Result<PublishManifest, LpmError> {
    read_publish_manifest_from_source(PublishSource::open(project_dir)?)
}

pub(crate) fn read_publish_manifest_from_source(
    source: PublishSource,
) -> Result<PublishManifest, LpmError> {
    source.validate_named_project_root()?;
    let PublishSource {
        project_dir: canonical_project_dir,
        directory: package_json_parent,
        identity: package_json_parent_identity,
    } = source;
    let package_json_path = canonical_project_dir.join("package.json");
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let package_json_file = match package_json_parent.open_with("package.json", &options) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(LpmError::NotFound(
                "no package.json found in current directory".to_string(),
            ));
        }
        Err(_) => {
            return Err(LpmError::Publish(
                "package.json changed or became unsafe while preparing the publish tarball".into(),
            ));
        }
    };
    let package_json_metadata = package_json_file.metadata().map_err(LpmError::Io)?;
    if !package_json_metadata.is_file()
        || publish_common::metadata_is_link_or_reparse(&package_json_metadata)
    {
        return Err(LpmError::Publish(
            "package.json changed or became unsafe while preparing the publish tarball".into(),
        ));
    }
    let content = lpm_common::read_text_file_capped_from_open_file_with_known_size(
        package_json_file.into_std(),
        &package_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        package_json_metadata.len(),
    )?;
    let pkg_json: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
            .map_err(|e| LpmError::PackageJson(e.to_string()))?;
    validate_publish_dependency_fields(&pkg_json)?;

    let name = pkg_json
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            LpmError::PackageJson(format!(
                "{} is missing \"name\"",
                package_json_path.display()
            ))
        })?
        .to_string();

    let version = pkg_json
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            LpmError::PackageJson(format!(
                "{} (package `{name}`) is missing \"version\"",
                package_json_path.display()
            ))
        })?
        .to_string();
    validate_publish_version(&version).map_err(|error| {
        LpmError::PackageJson(format!(
            "package.json \"version\" must be a valid semantic version (got \"{version}\"): {error}"
        ))
    })?;
    if let Some(private) = pkg_json.get("private") {
        let Some(private) = private.as_bool() else {
            return Err(LpmError::PackageJson(
                "package.json \"private\" must be a boolean when present".into(),
            ));
        };
        if private {
            return Err(LpmError::Publish(
                "package.json is marked as private; remove \"private\": true before publishing"
                    .into(),
            ));
        }
    }

    let lpm_json_content = read_optional_publish_text(
        &package_json_parent,
        Path::new("lpm.json"),
        &canonical_project_dir.join("lpm.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )?;
    let lpm_config = lpm_json_content
        .as_deref()
        .map(|content| {
            lpm_json::parse_lpm_json_with_root(Arc::clone(&package_json_parent), content)
                .map_err(|error| LpmError::Publish(lpm_json_refusal(content, error)))
        })
        .transpose()?;
    let env_schema_snapshot = lpm_config
        .as_ref()
        .and_then(|config| config.env_schema_resolution.clone());
    let lpm_json_override = match (&lpm_config, lpm_json_content.as_deref()) {
        (Some(config), Some(content)) => published_lpm_json(config, content)?,
        _ => None,
    };
    let lpm_json_publish_config = lpm_config.and_then(|config| config.publish);
    let publish_config =
        with_package_publish_config(lpm_json_publish_config.clone(), &pkg_json, &name);
    Ok(PublishManifest {
        package_json_path,
        package_json_parent,
        package_json_parent_identity,
        package_json_content: content,
        lpm_json_content,
        lpm_json_override,
        env_schema_snapshot,
        pkg_json,
        name,
        version,
        publish_config,
        lpm_json_publish_config,
        publish_control: None,
    })
}

fn with_package_publish_config(
    publish_config: Option<lpm_json::PublishConfig>,
    pkg_json: &serde_json::Value,
    published_name: &str,
) -> Option<lpm_json::PublishConfig> {
    let (npm, rest) = match publish_config {
        Some(mut config) => (config.npm.take(), Some(config)),
        None => (None, None),
    };
    match publish_common::with_package_publish_config(npm, pkg_json, Some(published_name)) {
        Some(npm) => Some(lpm_json::PublishConfig {
            npm: Some(npm),
            ..rest.unwrap_or_default()
        }),
        None => rest,
    }
}

pub(crate) fn select_publish_projection(
    source_manifest: PublishManifest,
) -> Result<PublishManifest, LpmError> {
    let Some(relative) = publish_common::publish_directory(&source_manifest.pkg_json)? else {
        return Ok(source_manifest);
    };
    let relative = relative.as_path();

    let source_root = source_manifest
        .package_json_path
        .parent()
        .ok_or_else(|| LpmError::Internal("publish package root changed".into()))?;
    let projection_path = source_root.join(relative);
    let projection_directory = publish_common::open_cap_directory_path(
        &source_manifest.package_json_parent,
        relative,
    )?
    .ok_or_else(|| {
        LpmError::PackageJson(format!(
            "package.json publishConfig.directory does not exist or is not a safe directory: {}",
            projection_path.display(),
        ))
    })?;
    let projection_path = projection_path.canonicalize().map_err(LpmError::Io)?;
    let projection_source =
        PublishSource::from_open_directory(projection_path, projection_directory)?;
    let mut projected = read_publish_manifest_from_source(projection_source)?;
    projected.publish_config = with_package_publish_config(
        source_manifest.lpm_json_publish_config,
        &source_manifest.pkg_json,
        &projected.name,
    );
    projected.publish_control = Some(PublishControl {
        source_path: source_root.to_path_buf(),
        source_dir: source_manifest.package_json_parent,
        pkg_json: source_manifest.pkg_json,
    });
    Ok(projected)
}

fn validate_publish_dependency_fields(pkg_json: &serde_json::Value) -> Result<(), LpmError> {
    for field in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        let Some(dependencies) = pkg_json.get(field) else {
            continue;
        };
        let Some(dependencies) = dependencies.as_object() else {
            return Err(LpmError::PackageJson(format!(
                "package.json \"{field}\" must be an object of package names to string ranges"
            )));
        };
        if let Some((name, _)) = dependencies.iter().find(|(_, range)| !range.is_string()) {
            return Err(LpmError::PackageJson(format!(
                "package.json \"{field}\" range for \"{}\" must be a string",
                lpm_common::sanitize_terminal_inline(name),
            )));
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
fn read_publish_manifest_with_selection_hook(
    project_dir: &Path,
    after_selection: impl FnOnce(),
) -> Result<PublishManifest, LpmError> {
    let selected = PublishSource::open(project_dir)?;
    after_selection();
    selected.validate_named_project_root()?;
    read_publish_manifest_from_source(selected)
}

pub(crate) fn validate_publish_version(version: &str) -> Result<lpm_semver::Version, &'static str> {
    let (without_build, build) = version
        .split_once('+')
        .map_or((version, None), |(base, build)| (base, Some(build)));
    if build.is_some_and(|identifiers| {
        identifiers.is_empty()
            || identifiers.contains('+')
            || !valid_semver_identifiers(identifiers, true)
    }) {
        return Err("invalid build metadata");
    }

    let (core, prerelease) = without_build
        .split_once('-')
        .map_or((without_build, None), |(core, prerelease)| {
            (core, Some(prerelease))
        });
    if prerelease.is_some_and(|identifiers| {
        identifiers.is_empty() || !valid_semver_identifiers(identifiers, false)
    }) {
        return Err("invalid prerelease identifiers");
    }

    let mut core_identifiers = core.split('.');
    let major = core_identifiers.next().ok_or("missing major version")?;
    let minor = core_identifiers.next().ok_or("missing minor version")?;
    let patch = core_identifiers.next().ok_or("missing patch version")?;
    if core_identifiers.next().is_some()
        || !valid_semver_number(major)
        || !valid_semver_number(minor)
        || !valid_semver_number(patch)
    {
        return Err("version core must contain three canonical numeric identifiers");
    }

    lpm_semver::Version::parse(version).map_err(|_| "version number is out of range")
}

fn valid_semver_number(identifier: &str) -> bool {
    !identifier.is_empty()
        && identifier.bytes().all(|byte| byte.is_ascii_digit())
        && (identifier == "0" || !identifier.starts_with('0'))
}

fn valid_semver_identifiers(identifiers: &str, allow_numeric_leading_zeroes: bool) -> bool {
    identifiers.split('.').all(|identifier| {
        !identifier.is_empty()
            && identifier
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && (allow_numeric_leading_zeroes
                || !identifier.bytes().all(|byte| byte.is_ascii_digit())
                || valid_semver_number(identifier))
    })
}

#[cfg(test)]
pub(super) fn prepare_publish_project_from_manifest(
    manifest: PublishManifest,
    workspace: Option<&lpm_workspace::Workspace>,
    validated_skills: &[crate::commands::skills::author::ValidatedSkillFile],
    scan_secrets: bool,
) -> Result<PublishProject, LpmError> {
    prepare_publish_project_from_manifest_with_options(
        manifest,
        workspace,
        validated_skills,
        scan_secrets,
        true,
        false,
    )
}

pub(super) fn prepare_publish_project_from_manifest_with_options(
    manifest: PublishManifest,
    workspace: Option<&lpm_workspace::Workspace>,
    validated_skills: &[crate::commands::skills::author::ValidatedSkillFile],
    scan_secrets: bool,
    targets_lpm: bool,
    allow_ts_exports: bool,
) -> Result<PublishProject, LpmError> {
    prepare_publish_project_from_manifest_with_hook_and_options(
        manifest,
        workspace,
        validated_skills,
        scan_secrets,
        targets_lpm,
        allow_ts_exports,
        || {},
    )
}

#[cfg(test)]
fn prepare_publish_project_from_manifest_with_hook(
    manifest: PublishManifest,
    workspace: Option<&lpm_workspace::Workspace>,
    validated_skills: &[crate::commands::skills::author::ValidatedSkillFile],
    scan_secrets: bool,
    before_tarball_preparation: impl FnOnce(),
) -> Result<PublishProject, LpmError> {
    prepare_publish_project_from_manifest_with_hook_and_options(
        manifest,
        workspace,
        validated_skills,
        scan_secrets,
        true,
        false,
        before_tarball_preparation,
    )
}

fn prepare_publish_project_from_manifest_with_hook_and_options(
    manifest: PublishManifest,
    workspace: Option<&lpm_workspace::Workspace>,
    validated_skills: &[crate::commands::skills::author::ValidatedSkillFile],
    scan_secrets: bool,
    targets_lpm: bool,
    allow_ts_exports: bool,
    before_tarball_preparation: impl FnOnce(),
) -> Result<PublishProject, LpmError> {
    manifest.validate_named_project_root()?;
    let package_json_parent = Arc::clone(&manifest.package_json_parent);
    let package_json_parent_identity = Arc::clone(&manifest.package_json_parent_identity);
    let package_json_path = manifest.package_json_path.clone();
    let project_root = package_json_path
        .parent()
        .ok_or_else(|| publish_project_changed_error(&package_json_path))?
        .to_path_buf();
    let PublishManifest {
        package_json_path: _,
        package_json_parent: _,
        package_json_parent_identity: _,
        package_json_content,
        lpm_json_content,
        lpm_json_override,
        env_schema_snapshot,
        mut pkg_json,
        name,
        version,
        publish_config,
        lpm_json_publish_config: _,
        publish_control,
    } = manifest;
    let mut prepared_package_json = package_json_content.into_bytes();
    let mut pkg_json_projected = false;
    if publish_common::package_json_value_requires_workspace_projection(&pkg_json) {
        let workspace = workspace.ok_or_else(|| {
            LpmError::PackageJson(
                "package.json uses workspace: or catalog: dependencies outside a workspace"
                    .to_string(),
            )
        })?;
        publish_common::rewrite_workspace_deps_in_package_json_value(
            &mut pkg_json,
            workspace,
            &project_root,
        )?;
        pkg_json_projected = true;
    }
    if crate::commands::manifest_projection::apply_publish_config_projection(
        &mut pkg_json,
        "publish",
    )? {
        pkg_json_projected = true;
    }
    publish_common::ensure_no_unpublished_workspace_or_catalog_specs(&pkg_json)?;
    if super::version_data::normalize_manifest_bin_field(&mut pkg_json) {
        pkg_json_projected = true;
    }
    if pkg_json_projected {
        prepared_package_json = serde_json::to_vec_pretty(&pkg_json).map_err(|error| {
            LpmError::PackageJson(format!(
                "failed to serialize projected package.json while preparing publish metadata: {error}"
            ))
        })?;
    }

    let lpm_config_content = read_optional_lpm_config_from_source_root(
        &package_json_parent,
        &project_root.join("lpm.config.json"),
    )?;
    let mut warnings =
        crate::commands::manifest_projection::validate_executable_ts_entrypoints_in_dir(
            &pkg_json,
            Some(&project_root),
            &name,
            "publish",
            allow_ts_exports,
        )?;
    let lpm_config_scan =
        lpm_config_content
            .as_ref()
            .map(|content| publish_common::PublishScanInput {
                path: "lpm.config.json",
                content: content.as_bytes(),
            });
    let extra_scan_files = lpm_config_scan.as_slice();
    let validated_skill_overrides = validated_skills
        .iter()
        .map(|skill| publish_common::PublishContentOverride {
            path: &skill.archive_path,
            content: &skill.content,
            include_if_missing: true,
        })
        .collect::<Vec<_>>();
    let license_fallbacks = read_workspace_root_license_fallbacks(
        &project_root,
        &package_json_parent,
        publish_control.as_ref(),
        workspace,
    )?;
    let mut content_overrides = Vec::with_capacity(2);
    if let Some(content) = lpm_config_content.as_ref() {
        content_overrides.push(publish_common::PublishContentOverride {
            path: "lpm.config.json",
            content: content.as_bytes(),
            include_if_missing: true,
        });
    }
    if let Some(content) = lpm_json_override
        .as_deref()
        .or(lpm_json_content.as_deref().map(str::as_bytes))
    {
        content_overrides.push(publish_common::PublishContentOverride {
            path: "lpm.json",
            content,
            include_if_missing: true,
        });
    }
    let fallback_files: Vec<publish_common::PublishContentOverride<'_>> = license_fallbacks
        .iter()
        .map(|(name, content)| publish_common::PublishContentOverride {
            path: name.as_str(),
            content: content.as_slice(),
            include_if_missing: true,
        })
        .collect();
    let mut excluded_paths = Vec::with_capacity(2);
    if lpm_config_content.is_none() {
        excluded_paths.push("lpm.config.json");
    }
    if lpm_json_content.is_none() {
        excluded_paths.push("lpm.json");
    }
    before_tarball_preparation();
    let mut compare_scratch = Vec::new();
    ensure_optional_publish_document_unchanged(
        &package_json_parent,
        Path::new("lpm.config.json"),
        &project_root.join("lpm.config.json"),
        lpm_config_content.as_deref().map(str::as_bytes),
        &mut compare_scratch,
    )?;
    ensure_optional_publish_document_unchanged(
        &package_json_parent,
        Path::new("lpm.json"),
        &project_root.join("lpm.json"),
        lpm_json_content.as_deref().map(str::as_bytes),
        &mut compare_scratch,
    )?;
    if let Some(snapshot) = &env_schema_snapshot {
        snapshot
            .verify_dependencies()
            .map_err(|error| LpmError::Publish(error.to_string()))?;
    }
    let lpm_config = lpm_config_content
        .as_deref()
        .map(parse_validated_lpm_config_metadata)
        .transpose()?;
    let explicit_ecosystem = lpm_config
        .as_ref()
        .and_then(|config| config.get("ecosystem"))
        .and_then(serde_json::Value::as_str);
    let effective_quality_ecosystem = if let Some(eco) = explicit_ecosystem {
        Some(eco)
    } else if !targets_lpm || pkg_json_has_js_entrypoints(&pkg_json) {
        Some("js")
    } else {
        None
    };
    let prepared_tarball = publish_common::prepare_tarball_from_source_root(
        &pkg_json,
        publish_common::TarballOptions {
            package_json_content: Some(&prepared_package_json),
            scan_secrets,
            extra_scan_files,
            content_overrides: &content_overrides,
            fallback_files: &fallback_files,
            excluded_paths: &excluded_paths,
            validated_authored_skills: &validated_skill_overrides,
            collect_quality: true,
            explicit_ecosystem: effective_quality_ecosystem,
            skip_ancestor_ignores: publish_control.is_some(),
        },
        &package_json_parent,
        &project_root,
    )?;
    if let Some(snapshot) = &env_schema_snapshot {
        snapshot
            .verify_dependencies()
            .map_err(|error| LpmError::Publish(error.to_string()))?;
    }
    let tarball_data = std::sync::Arc::new(prepared_tarball.data);
    let tarball_hashes = std::sync::Arc::new(prepared_tarball.hashes);
    let tarball_size = tarball_data.len();
    let readme = prepared_tarball.readme;
    warnings.extend(prepared_tarball.warnings);
    validate_publish_tarball_size(tarball_size)?;

    let (detected_ecosystem, swift_manifest) = detect_publish_ecosystem_for_targets(
        &tarball_data,
        &prepared_tarball.files,
        lpm_config.as_ref(),
        &pkg_json,
        targets_lpm,
    )?;
    validate_named_project_root(
        &project_root,
        &package_json_parent_identity,
        &package_json_path,
    )?;

    Ok(PublishProject {
        source_dir: package_json_parent,
        publish_control,
        pkg_json,
        name,
        version,
        publish_config,
        readme,
        tarball_data,
        tarball_hashes,
        tarball_files: prepared_tarball.files,
        secret_scan: prepared_tarball.secret_scan,
        tarball_size,
        lpm_config,
        detected_ecosystem,
        swift_manifest,
        quality_collector: prepared_tarball.quality_collector,
        package_json_bytes: prepared_tarball.package_json_bytes,
        warnings,
    })
}

const MAX_ROOT_LICENSE_FALLBACK_FILES: usize = 8;
const MAX_ROOT_LICENSE_FALLBACK_TOTAL_BYTES: u64 = lpm_common::CONFIG_FILE_SIZE_CAP_BYTES;

fn read_workspace_root_license_fallbacks(
    project_root: &Path,
    package_dir: &cap_std::fs::Dir,
    publish_control: Option<&PublishControl>,
    workspace: Option<&lpm_workspace::Workspace>,
) -> Result<Vec<(String, Vec<u8>)>, LpmError> {
    // 1. Keep the artifact root's own license document if one is already present.
    if directory_has_regular_license_file(package_dir, project_root)? {
        return Ok(Vec::new());
    }

    // Locate the open workspace root safely without following symlinks,
    // starting from `publish_control.source_dir` when projected so workspace
    // member globs match the member directory rather than its dist subfolder.
    let (lookup_path, lookup_dir) = match publish_control {
        Some(control) => (control.source_path.as_path(), control.source_dir.as_ref()),
        None => (project_root, package_dir),
    };
    let open_ws_root =
        match lpm_workspace::find_workspace_root_from_open_project(lookup_path, lookup_dir) {
            Ok(Some(root)) if !lpm_workspace::is_same_directory(root.path(), lookup_path) => {
                Some(root.into_parts())
            }
            Ok(_) => match workspace {
                Some(ws) if !lpm_workspace::is_same_directory(&ws.root, lookup_path) => {
                    let root_path = ws.root.canonicalize().unwrap_or_else(|_| ws.root.clone());
                    let root_dir = publish_common::open_tarball_source_root(&root_path)?;
                    Some((root_path, root_dir))
                }
                _ => None,
            },
            Err(_) => None,
        };

    // 2. For `publishConfig.directory` projections, check the member's actual
    //    source directory FIRST so a member's own license document is shipped
    //    instead of falling back to the workspace root's license. Honor
    //    `.gitignore` rules (member, intermediate ancestors, and workspace
    //    root) so gitignored files are never copied from outside `dist/`,
    //    while intentionally NOT applying `.npmignore` (npm always includes
    //    root `LICENSE` regardless of `.npmignore` patterns like `*` + `!dist`).
    if let Some(control) = publish_control {
        let member_gitignore =
            load_gitignore_matcher(&control.source_dir, &control.source_path, Path::new(""))?;
        let mut ancestor_gitignores = Vec::new();
        if let Some((root_path, root_dir)) = open_ws_root.as_ref() {
            if let Some(matcher) = load_gitignore_matcher(root_dir, root_path, root_path)? {
                ancestor_gitignores.push(matcher);
            }
            if let Ok(rel_from_root) = control.source_path.strip_prefix(root_path) {
                let mut cur_path = root_path.clone();
                let mut components = rel_from_root.components().peekable();
                while let Some(comp) = components.next() {
                    if components.peek().is_none() {
                        break;
                    }
                    cur_path.push(comp);
                    if let Ok(cur_dir) = publish_common::open_tarball_source_root(&cur_path)
                        && let Some(matcher) =
                            load_gitignore_matcher(&cur_dir, &cur_path, &cur_path)?
                    {
                        ancestor_gitignores.push(matcher);
                    }
                }
            }
        }
        let member_licenses = read_bounded_license_files_from_dir(
            &control.source_dir,
            &control.source_path,
            publish_common::is_member_license_file_name,
            &ancestor_gitignores,
            member_gitignore.as_ref(),
            "package",
        )?;
        if !member_licenses.is_empty() {
            return Ok(member_licenses);
        }
    }

    // 3. Fall back to the workspace root's license document when the member
    //    has none, respecting the workspace root's `.gitignore`.
    let Some((root_path, root_dir)) = open_ws_root else {
        return Ok(Vec::new());
    };
    let root_gitignore = load_gitignore_matcher(&root_dir, &root_path, Path::new(""))?;

    read_bounded_license_files_from_dir(
        &root_dir,
        &root_path,
        publish_common::is_root_license_file_name,
        &[],
        root_gitignore.as_ref(),
        "workspace root",
    )
}

fn directory_has_regular_license_file(
    dir: &cap_std::fs::Dir,
    dir_path: &Path,
) -> Result<bool, LpmError> {
    for entry in dir.entries().map_err(LpmError::Io)? {
        let entry = entry.map_err(LpmError::Io)?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !publish_common::is_member_license_file_name(name_str) {
            continue;
        }
        let meta = match dir.symlink_metadata(&name) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(LpmError::Publish(format!(
                    "failed to inspect package license file `{}`: {error}",
                    dir_path.join(&name).display()
                )));
            }
        };
        if meta.is_file() && !publish_common::metadata_is_link_or_reparse(&meta) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn load_gitignore_matcher(
    dir: &cap_std::fs::Dir,
    dir_path: &Path,
    base_dir: &Path,
) -> Result<Option<crate::commands::publish_files::NpmIgnoreMatcher>, LpmError> {
    let meta = match dir.symlink_metadata(".gitignore") {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(LpmError::Io(error)),
    };
    let is_symlink = publish_common::metadata_is_link_or_reparse(&meta);
    if !is_symlink && !meta.is_file() {
        return Ok(None);
    }
    crate::commands::publish_files::load_npm_ignore_matcher(
        dir,
        Some(dir_path),
        Some(dir_path),
        base_dir,
        ".gitignore",
        crate::commands::publish_files::IgnoreSource::GitIgnore,
        is_symlink,
        true,
    )
}

fn read_bounded_license_files_from_dir(
    dir: &cap_std::fs::Dir,
    dir_path: &Path,
    predicate: fn(&str) -> bool,
    ancestor_matchers: &[crate::commands::publish_files::NpmIgnoreMatcher],
    gitignore: Option<&crate::commands::publish_files::NpmIgnoreMatcher>,
    label: &str,
) -> Result<Vec<(String, Vec<u8>)>, LpmError> {
    let mut names = Vec::new();
    for entry in dir.entries().map_err(LpmError::Io)? {
        let entry = entry.map_err(LpmError::Io)?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !predicate(name_str) {
            continue;
        }
        let local_matchers = gitignore.map_or(&[][..], std::slice::from_ref);
        if (!ancestor_matchers.is_empty() || !local_matchers.is_empty())
            && crate::commands::publish_files::evaluate_ignore_matchers(
                Some(dir_path),
                ancestor_matchers,
                local_matchers,
                Path::new(name_str),
                false,
                &[],
                None,
            )
            .ignored
        {
            continue;
        }
        let meta = match dir.symlink_metadata(&name) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(LpmError::Publish(format!(
                    "failed to inspect {label} license file `{}`: {error}",
                    dir_path.join(&name).display()
                )));
            }
        };
        if meta.is_file() && !publish_common::metadata_is_link_or_reparse(&meta) {
            names.push(name_str.to_string());
        }
    }
    names.sort_unstable();
    if names.len() > MAX_ROOT_LICENSE_FALLBACK_FILES {
        return Err(LpmError::Publish(format!(
            "{label} has {} license files, exceeding the {MAX_ROOT_LICENSE_FALLBACK_FILES}-file fallback limit",
            names.len()
        )));
    }

    let per_file_cap = lpm_common::CONFIG_FILE_SIZE_CAP_BYTES;
    let mut total_bytes = 0u64;
    let mut licenses = Vec::with_capacity(names.len());
    for name in names {
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        let file = match dir.open_with(&name, &options) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(LpmError::Publish(format!(
                    "failed to read {label} license file `{}`: {error}",
                    dir_path.join(&name).display()
                )));
            }
        };
        let meta = file.metadata().map_err(LpmError::Io)?;
        if !meta.is_file() || publish_common::metadata_is_link_or_reparse(&meta) {
            continue;
        }
        if meta.len() > per_file_cap {
            return Err(LpmError::Publish(format!(
                "{label} license file `{name}` exceeds the {per_file_cap}-byte limit"
            )));
        }
        let remaining = MAX_ROOT_LICENSE_FALLBACK_TOTAL_BYTES.saturating_sub(total_bytes);
        if meta.len() > remaining {
            return Err(LpmError::Publish(format!(
                "{label} fallback license files exceed the {MAX_ROOT_LICENSE_FALLBACK_TOTAL_BYTES}-byte aggregate limit"
            )));
        }
        let read_cap = per_file_cap.min(remaining);
        let mut std_file = file.into_std();
        let bytes = match lpm_common::read_opened_file_capped(
            &mut std_file,
            &dir_path.join(&name),
            read_cap,
            meta.len(),
        ) {
            Ok(bytes) => bytes,
            Err(lpm_common::BoundedReadError::TooLarge { .. }) => {
                return Err(LpmError::Publish(format!(
                    "{label} fallback license files exceed the {MAX_ROOT_LICENSE_FALLBACK_TOTAL_BYTES}-byte aggregate limit"
                )));
            }
            Err(lpm_common::BoundedReadError::Io { source, .. }) => {
                return Err(LpmError::Io(source));
            }
            Err(error) => return Err(LpmError::Publish(error.to_string())),
        };
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        licenses.push((name, bytes));
    }

    Ok(licenses)
}

fn validate_named_project_root(
    project_root: &Path,
    expected: &same_file::Handle,
    package_json_path: &Path,
) -> Result<(), LpmError> {
    let current = publish_common::open_tarball_source_root(project_root)
        .and_then(|directory| {
            same_file::Handle::from_file(directory.into_std_file()).map_err(LpmError::Io)
        })
        .map_err(|_| publish_project_changed_error(package_json_path))?;
    if &current != expected {
        return Err(publish_project_changed_error(package_json_path));
    }
    Ok(())
}

fn publish_project_changed_error(package_json_path: &Path) -> LpmError {
    LpmError::Publish(format!(
        "{} changed while preparing the publish tarball; retry the command",
        package_json_path.display()
    ))
}

pub(crate) fn validate_publish_tarball_size(tarball_size: usize) -> Result<(), LpmError> {
    tarball_within(tarball_size, MAX_PUBLISH_TARBALL_BYTES as u64, "")
}

/// Refuses a tarball the LPM registry would refuse for its size.
pub(crate) fn validate_lpm_registry_tarball_size(tarball_size: usize) -> Result<(), LpmError> {
    tarball_within(
        tarball_size,
        publish_common::MAX_LPM_REGISTRY_TARBALL_BYTES,
        " for the LPM registry",
    )
}

/// Refuses a tarball of `files` files, which the LPM registry would refuse
/// for their number.
pub(crate) fn validate_lpm_registry_file_count(files: usize) -> Result<(), LpmError> {
    let max = publish_common::MAX_LPM_REGISTRY_ARCHIVE_FILES;
    if files > max {
        return Err(LpmError::Publish(format!(
            "tarball has too many files for the LPM registry: {files} (max {max}); publish fewer files with the package.json `files` field or .npmignore"
        )));
    }
    Ok(())
}

/// Refuses a publish request of `body_size` bytes that lpm.dev would refuse
/// for its size, keeping `reserve` bytes of the limit for what the upload
/// adds after the check, as a provenance bundle.
pub(crate) fn validate_lpm_registry_body_size(
    body_size: u64,
    reserve: u64,
) -> Result<(), LpmError> {
    let max = publish_common::MAX_LPM_REGISTRY_BODY_BYTES;
    if body_size.saturating_add(reserve) > max {
        let kept = if reserve > 0 {
            format!(
                ", less {} kept for its provenance bundle",
                lpm_common::format_bytes(reserve)
            )
        } else {
            String::new()
        };
        return Err(LpmError::Publish(format!(
            "publish request too large for the LPM registry: {} (max {}{kept}), the package's metadata with its file list and README; publish fewer files or a shorter README",
            lpm_common::format_bytes_past(body_size),
            lpm_common::format_bytes(max)
        )));
    }
    Ok(())
}

fn tarball_within(tarball_size: usize, max: u64, target: &str) -> Result<(), LpmError> {
    let size = tarball_size as u64;
    if size > max {
        return Err(LpmError::Publish(format!(
            "tarball too large{target}: {} (max {})",
            lpm_common::format_bytes_past(size),
            lpm_common::format_bytes(max)
        )));
    }
    Ok(())
}

pub(crate) fn read_optional_publish_text(
    source_dir: &cap_std::fs::Dir,
    relative_path: &Path,
    display_path: &Path,
    max_bytes: u64,
) -> Result<Option<String>, LpmError> {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = match source_dir.open_with(relative_path, &options) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(LpmError::Publish(format!(
                "{} changed or became unsafe while preparing the publish tarball",
                display_path.display()
            )));
        }
    };
    let metadata = file.metadata().map_err(LpmError::Io)?;
    if !metadata.is_file() || publish_common::metadata_is_link_or_reparse(&metadata) {
        return Err(LpmError::Publish(format!(
            "{} changed or became unsafe while preparing the publish tarball",
            display_path.display()
        )));
    }
    let content = lpm_common::read_text_file_capped_from_open_file_with_known_size(
        file.into_std(),
        display_path,
        max_bytes,
        metadata.len(),
    )?;
    Ok(Some(content))
}

fn ensure_optional_publish_document_unchanged(
    source_dir: &cap_std::fs::Dir,
    relative_path: &Path,
    display_path: &Path,
    expected: Option<&[u8]>,
    scratch: &mut Vec<u8>,
) -> Result<(), LpmError> {
    let changed = || {
        LpmError::Publish(format!(
            "{} changed while preparing the publish tarball; retry the command",
            display_path.display()
        ))
    };
    let Some(expected) = expected else {
        return match source_dir.symlink_metadata(relative_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(changed()),
            Err(error) => Err(LpmError::Io(error)),
        };
    };
    if scratch.is_empty() {
        scratch.resize(64 * 1024, 0);
    }
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = source_dir
        .open_with(relative_path, &options)
        .map_err(|_| changed())?;
    let metadata = file.metadata().map_err(|_| changed())?;
    if !metadata.is_file()
        || publish_common::metadata_is_link_or_reparse(&metadata)
        || metadata.len() != expected.len() as u64
    {
        return Err(changed());
    }
    let mut file = file.into_std();
    for expected_chunk in expected.chunks(scratch.len()) {
        let current = &mut scratch[..expected_chunk.len()];
        file.read_exact(current).map_err(|_| changed())?;
        if current != expected_chunk {
            return Err(changed());
        }
    }
    if file.read(&mut scratch[..1]).map_err(|_| changed())? != 0 {
        return Err(changed());
    }
    Ok(())
}

pub(crate) fn read_optional_lpm_config_from_source_root(
    source_dir: &cap_std::fs::Dir,
    path: &Path,
) -> Result<Option<String>, LpmError> {
    let Some(content) = read_optional_publish_text(
        source_dir,
        Path::new("lpm.config.json"),
        path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )?
    else {
        return Ok(None);
    };
    crate::lpm_config::parse_and_validate(path, &content)?;
    Ok(Some(content))
}

fn parse_validated_lpm_config_metadata(content: &str) -> Result<serde_json::Value, LpmError> {
    serde_json::from_str(content).map_err(|error| {
        LpmError::Internal(format!(
            "failed to reparse validated lpm.config.json while preparing publish metadata: {error}"
        ))
    })
}

#[cfg(test)]
pub(super) fn read_optional_lpm_config(
    project_dir: &Path,
) -> Result<Option<serde_json::Value>, LpmError> {
    let canonical_root = project_dir.canonicalize().map_err(LpmError::Io)?;
    let source_dir = publish_common::open_tarball_source_root(&canonical_root)?;
    read_optional_lpm_config_from_source_root(&source_dir, &canonical_root.join("lpm.config.json"))?
        .as_deref()
        .map(parse_validated_lpm_config_metadata)
        .transpose()
}

fn pkg_json_has_js_entrypoints(pkg_json: &serde_json::Value) -> bool {
    const JS_ENTRYPOINT_FIELDS: &[&str] = &[
        "main",
        "module",
        "exports",
        "bin",
        "browser",
        "types",
        "typings",
        "react-native",
        "svelte",
    ];
    JS_ENTRYPOINT_FIELDS
        .iter()
        .any(|field| pkg_json.get(*field).is_some_and(|value| !value.is_null()))
}

#[cfg(test)]
pub(super) fn detect_publish_ecosystem(
    tarball_data: &[u8],
    tarball_files: &[publish_common::TarballFile],
    lpm_config: Option<&serde_json::Value>,
) -> Result<(String, Option<serde_json::Value>), LpmError> {
    detect_publish_ecosystem_for_targets(
        tarball_data,
        tarball_files,
        lpm_config,
        &serde_json::json!({}),
        true,
    )
}

pub(super) fn detect_publish_ecosystem_for_targets(
    tarball_data: &[u8],
    tarball_files: &[publish_common::TarballFile],
    lpm_config: Option<&serde_json::Value>,
    pkg_json: &serde_json::Value,
    targets_lpm: bool,
) -> Result<(String, Option<serde_json::Value>), LpmError> {
    let explicit_ecosystem = lpm_config
        .and_then(|config| config.get("ecosystem"))
        .and_then(|v| v.as_str());
    let has_package_swift = tarball_files
        .iter()
        .any(|file| file.path == "Package.swift");

    let detected_ecosystem = if let Some(eco) = explicit_ecosystem {
        eco.to_string()
    } else if targets_lpm && has_package_swift && !pkg_json_has_js_entrypoints(pkg_json) {
        "swift".to_string()
    } else {
        "js".to_string()
    };

    let swift_manifest = if targets_lpm && detected_ecosystem == "swift" {
        Some(dump_swift_manifest_from_publish_artifact(tarball_data)?)
    } else {
        None
    };

    Ok((detected_ecosystem, swift_manifest))
}

/// Each inspection compiles Package.swift with empty module caches, which has
/// taken 28 s for a valid manifest on hosted CI runners.
const SWIFT_MANIFEST_INSPECTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

fn dump_swift_manifest_from_publish_artifact(
    tarball_data: &[u8],
) -> Result<serde_json::Value, LpmError> {
    dump_swift_manifest_from_publish_artifact_with_command(
        tarball_data,
        std::ffi::OsStr::new("swift"),
        SWIFT_MANIFEST_INSPECTION_TIMEOUT,
        4 * 1024 * 1024,
    )
}

fn dump_swift_manifest_from_publish_artifact_with_command(
    tarball_data: &[u8],
    program: &std::ffi::OsStr,
    timeout: std::time::Duration,
    output_limit: usize,
) -> Result<serde_json::Value, LpmError> {
    use std::io::Write as _;

    let snapshot = tempfile::tempdir().map_err(LpmError::Io)?;
    let package_root = snapshot.path().join("package");
    std::fs::create_dir(&package_root).map_err(LpmError::Io)?;
    let decoder =
        std::io::BufReader::with_capacity(64 * 1024, flate2::read::GzDecoder::new(tarball_data));
    let archive_limits = lpm_extractor::TarArchiveLimits {
        max_entry_bytes: publish_common::MAX_UNCOMPRESSED_TARBALL_BYTES,
        max_path_depth: publish_common::MAX_PUBLISH_ARCHIVE_PATH_DEPTH,
        ..lpm_extractor::TarArchiveLimits::new(publish_common::MAX_PUBLISH_ARCHIVE_ENTRIES)
    };
    lpm_extractor::visit_tar_archive(decoder, archive_limits, |mut entry| {
        if !entry.header().entry_type().is_file() {
            return Err(LpmError::Internal(
                "Swift publish artifact contains a non-file entry".into(),
            ));
        }
        let path = entry.path();
        let mut components = path.components();
        let Some(std::path::Component::Normal(prefix)) = components.next() else {
            return Err(LpmError::Internal(
                "Swift publish artifact contains an invalid path".into(),
            ));
        };
        if prefix != std::ffi::OsStr::new("package") {
            return Err(LpmError::Internal(
                "Swift publish artifact contains an invalid root".into(),
            ));
        }
        let mut relative = std::path::PathBuf::new();
        for component in components {
            let std::path::Component::Normal(name) = component else {
                return Err(LpmError::Internal(
                    "Swift publish artifact contains an unsafe path".into(),
                ));
            };
            relative.push(name);
        }
        if relative.as_os_str().is_empty() {
            return Err(LpmError::Internal(
                "Swift publish artifact contains an empty path".into(),
            ));
        }
        let output = package_root.join(relative);
        if let Some(parent) = output.parent() {
            std::fs::create_dir_all(parent).map_err(LpmError::Io)?;
        }
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)
            .map_err(LpmError::Io)?;
        let mut writer = std::io::BufWriter::with_capacity(64 * 1024, file);
        std::io::copy(&mut entry, &mut writer).map_err(LpmError::Io)?;
        writer.flush().map_err(LpmError::Io)?;
        Ok(std::ops::ControlFlow::<()>::Continue(()))
    })
    .map_err(|error| {
        crate::commands::npmrc::report_note(error.with_note("Swift manifest inspection failed"))
    })?;
    #[cfg(target_os = "macos")]
    let apple_developer_dir = if program == std::ffi::OsStr::new("swift") {
        Some(apple_swift_developer_directory()?)
    } else {
        None
    };
    #[cfg(target_os = "macos")]
    let apple_sdk = apple_developer_dir
        .as_ref()
        .map(|developer_dir| {
            let sdk = if developer_dir.ends_with("Contents/Developer") {
                developer_dir.join("Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk")
            } else {
                developer_dir.join("SDKs/MacOSX.sdk")
            };
            sdk.canonicalize().map_err(swift_inspection_error)
        })
        .transpose()?;
    #[cfg(not(test))]
    let sandbox_program = program.to_owned();
    #[cfg(test)]
    let sandbox_program = stage_swift_manifest_test_program(program, &package_root)
        .ok_or_else(|| swift_inspection_error("could not stage the test inspector"))?;
    #[cfg(target_os = "macos")]
    let sandbox_program = if let Some(developer_dir) = &apple_developer_dir {
        let swift = if developer_dir.ends_with("Contents/Developer") {
            developer_dir.join("Toolchains/XcodeDefault.xctoolchain/usr/bin/swift")
        } else {
            developer_dir.join("usr/bin/swift")
        };
        swift.into_os_string()
    } else {
        sandbox_program
    };
    let sandbox_home = snapshot.path().join("home");
    let sandbox_cache = snapshot.path().join("cache");
    let sandbox_store = snapshot.path().join("store");
    let swiftpm_module_cache = sandbox_cache.join("swiftpm-module-cache");
    let clang_module_cache = sandbox_cache.join("clang-module-cache");
    for directory in [
        &sandbox_home,
        &sandbox_cache,
        &sandbox_store,
        &swiftpm_module_cache,
        &clang_module_cache,
    ] {
        std::fs::create_dir_all(directory).map_err(LpmError::Io)?;
    }
    let spec = lpm_sandbox::SandboxSpec {
        package_dir: package_root.clone(),
        project_dir: package_root.clone(),
        package_name: "swift-publish-inspection".into(),
        package_version: "0.0.0".into(),
        store_root: sandbox_store,
        home_dir: sandbox_home.clone(),
        tmpdir: sandbox_cache.clone(),
        read_project_full: false,
        secret_read_allow: Vec::new(),
        dependency_read_dirs: Vec::new(),
        dependency_links: Vec::new(),
        dependency_package_roots: Vec::new(),
        workspace_read_dirs: Vec::new(),
        source_read_dirs: Vec::new(),
        unix_socket_connect_allow: Vec::new(),
        extra_write_dirs: Vec::new(),
    };
    let options = lpm_sandbox::SandboxOptions {
        deny_outbound_network: true,
        build_cache_isolation: true,
        #[cfg(target_os = "linux")]
        virtualize_self_process_group: true,
        #[cfg(target_os = "macos")]
        apple_developer_dir: apple_developer_dir.clone(),
        #[cfg(target_os = "macos")]
        apple_build_tools: false,
        ..lpm_sandbox::SandboxOptions::default()
    };
    let sandbox = lpm_sandbox::new_for_platform_with_options(
        spec,
        lpm_sandbox::SandboxMode::Enforce,
        options,
    )
    .map_err(swift_inspection_error)?;
    if sandbox.posture() != lpm_sandbox::SandboxPosture::Strict {
        return Err(swift_inspection_error(
            "strict process isolation is unavailable",
        ));
    }
    let environment = [
        (
            std::ffi::OsString::from("PATH"),
            std::ffi::OsString::from(swift_manifest_tool_path()),
        ),
        (
            std::ffi::OsString::from("HOME"),
            sandbox_home.as_os_str().to_owned(),
        ),
        (
            std::ffi::OsString::from("TMPDIR"),
            sandbox_cache.as_os_str().to_owned(),
        ),
        (
            std::ffi::OsString::from("XDG_CACHE_HOME"),
            sandbox_cache.as_os_str().to_owned(),
        ),
        (
            std::ffi::OsString::from("SWIFTPM_MODULECACHE_OVERRIDE"),
            swiftpm_module_cache.as_os_str().to_owned(),
        ),
        (
            std::ffi::OsString::from("CLANG_MODULE_CACHE_PATH"),
            clang_module_cache.as_os_str().to_owned(),
        ),
    ];
    #[cfg(target_os = "macos")]
    let environment = {
        let mut environment = Vec::from(environment);
        if let Some(developer_dir) = &apple_developer_dir {
            environment.push(("DEVELOPER_DIR".into(), developer_dir.as_os_str().to_owned()));
        }
        if let Some(sdk) = &apple_sdk {
            environment.push(("SDKROOT".into(), sdk.as_os_str().to_owned()));
        }
        environment
    };
    let mut command = lpm_sandbox::SandboxedCommand::new(sandbox_program)
        .arg("package")
        .arg("--disable-sandbox");
    #[cfg(target_os = "macos")]
    if let Some(sdk) = &apple_sdk {
        command = command.arg("--sdk").arg(sdk);
    }
    command = command
        .arg("dump-package")
        .current_dir(package_root)
        .envs_cleared(environment);
    command.stdin = lpm_sandbox::SandboxStdio::Null;
    command.stdout = lpm_sandbox::SandboxStdio::Piped;
    command.stderr = lpm_sandbox::SandboxStdio::Piped;
    let mut child = sandbox.spawn(command).map_err(|error| {
        let message = error.to_string();
        if message.contains("No such file or directory") || message.contains("os error 2") {
            LpmError::Swift(format!(
                "Swift manifest inspection failed: `{}` executable was not found on PATH. \
                 Install a compatible Swift toolchain, or set `\"ecosystem\": \"js\"` in lpm.config.json if this is a JavaScript package.",
                program.to_string_lossy()
            ))
        } else {
            swift_inspection_error(error)
        }
    })?;
    let Some(stdout) = child.stdout.take() else {
        let cleanup = terminate_swift_manifest_child(&mut child);
        return Err(swift_inspection_error(
            crate::commands::rebuild::process_tree::with_survivors(
                "could not capture Swift compiler output",
                cleanup,
            ),
        ));
    };
    let Some(stderr) = child.stderr.take() else {
        let cleanup = terminate_swift_manifest_child(&mut child);
        return Err(swift_inspection_error(
            crate::commands::rebuild::process_tree::with_survivors(
                "could not capture Swift compiler output",
                cleanup,
            ),
        ));
    };
    let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stdout_reader = match spawn_bounded_swift_output_reader(
        stdout,
        output_limit,
        Arc::clone(&cancelled),
        "lpm-swift-manifest-stdout",
    ) {
        Ok(reader) => reader,
        Err(error) => {
            let cleanup = terminate_swift_manifest_child(&mut child);
            return Err(swift_inspection_error(
                crate::commands::rebuild::process_tree::with_survivors(error.to_string(), cleanup),
            ));
        }
    };
    let stderr_reader = match spawn_bounded_swift_output_reader(
        stderr,
        output_limit,
        Arc::clone(&cancelled),
        "lpm-swift-manifest-stderr",
    ) {
        Ok(reader) => reader,
        Err(error) => {
            let cleanup = terminate_swift_manifest_child(&mut child);
            let _ = stdout_reader.join();
            return Err(swift_inspection_error(
                crate::commands::rebuild::process_tree::with_survivors(error.to_string(), cleanup),
            ));
        }
    };
    // A process the kill missed can keep the output pipes open, so an
    // inspection that failed returns without waiting for its readers.
    let status = crate::commands::rebuild::process_tree::wait_with_timeout_or_cancel(
        child,
        &timeout,
        &cancelled,
        "Swift manifest output exceeded the configured limit",
    )
    .map_err(swift_inspection_error)?;
    let stdout = joined_swift_output(stdout_reader, "Swift output reader failed")?;
    let stderr = joined_swift_output(stderr_reader, "Swift diagnostic reader failed")?;
    if !status.success() {
        return Err(swift_manifest_failure(&status, &stderr));
    }
    serde_json::from_slice::<serde_json::Value>(&stdout).map_err(swift_inspection_error)
}

/// What a Swift output reader read. A reader that panicked is LPM's own
/// failure, not the manifest's, and is reported as `failure`.
fn joined_swift_output(
    reader: std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
    failure: &str,
) -> Result<Vec<u8>, LpmError> {
    reader
        .join()
        .map_err(|_| LpmError::Internal(format!("Swift manifest inspection failed: {failure}")))?
        .map_err(swift_inspection_error)
}

/// The error a Swift manifest inspection that exited with `status` reports,
/// with the compiler's diagnostic. A diagnostic can echo a dependency URL,
/// so the URLs in it lose their userinfo and query before it's cut to
/// length, which could leave part of a secret no longer reading as a URL.
fn swift_manifest_failure(status: &std::process::ExitStatus, stderr: &[u8]) -> LpmError {
    let diagnostic = String::from_utf8_lossy(stderr);
    let diagnostic = lpm_http::redact_urls_in_text(&diagnostic);
    swift_inspection_error(crate::swift_manifest::swift_failure_reason(
        status,
        diagnostic.as_bytes(),
    ))
}

fn swift_inspection_error(error: impl std::fmt::Display) -> LpmError {
    LpmError::Swift(format!(
        "Swift manifest inspection failed: {error}. Fix Package.swift or install a compatible Swift toolchain before publishing."
    ))
}

#[cfg(target_os = "macos")]
fn apple_swift_developer_directory() -> Result<std::path::PathBuf, LpmError> {
    lpm_common::platform::macos_selected_developer_dir()
        .ok_or_else(|| swift_inspection_error("Xcode Command Line Tools are not configured"))
}

fn swift_manifest_tool_path() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        r"C:\Windows\System32;C:\Program Files\Swift\Toolchains\0.0.0+Asserts\usr\bin"
    }
    #[cfg(target_os = "macos")]
    {
        "/usr/bin:/bin:/usr/sbin:/sbin"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        "/usr/local/swift/usr/bin:/usr/local/bin:/usr/bin:/bin"
    }
}

#[cfg(test)]
fn stage_swift_manifest_test_program(
    program: &std::ffi::OsStr,
    package_root: &Path,
) -> Option<std::ffi::OsString> {
    let source = Path::new(program);
    if !source.is_absolute() {
        return Some(program.to_owned());
    }
    let destination = package_root.join(".lpm-swift-manifest-inspector");
    std::fs::copy(source, &destination).ok()?;
    Some(destination.into_os_string())
}

fn spawn_bounded_swift_output_reader(
    reader: impl std::io::Read + Send + 'static,
    output_limit: usize,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
    thread_name: &str,
) -> std::io::Result<std::thread::JoinHandle<std::io::Result<Vec<u8>>>> {
    let output_limit = u64::try_from(output_limit).unwrap_or(u64::MAX);
    std::thread::Builder::new()
        .name(thread_name.to_string())
        .spawn(move || {
            let result = lpm_common::read_stream_capped(reader, output_limit);
            if result.is_err() {
                cancelled.store(true, std::sync::atomic::Ordering::Release);
            }
            result
        })
}

fn terminate_swift_manifest_child(
    child: &mut std::process::Child,
) -> Result<(), lpm_sandbox::SurvivingProcesses> {
    let cleanup = crate::commands::rebuild::process_tree::kill_process_tree(child);
    let _ = child.wait();
    cleanup
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_swift_diagnostic_is_reported_without_the_secrets_of_its_urls() {
        use std::os::unix::process::ExitStatusExt as _;

        let secret_url =
            "https://swift-user:swift-secret@git.example.test/dependency.git?token=swift-query";
        // A diagnostic the reported length cuts inside the URL's userinfo.
        let cut_inside_the_userinfo =
            "x".repeat(4096 - "error: cannot fetch https://swift-user:swi".len());
        for (diagnostic, kept) in [
            (
                format!("error: cannot fetch {secret_url}: authentication failed"),
                "error: cannot fetch https://git.example.test/dependency.git authentication failed",
            ),
            (
                format!("{cut_inside_the_userinfo}error: cannot fetch {secret_url}"),
                "error: cannot fetch https://git.example",
            ),
        ] {
            let error = swift_manifest_failure(
                &std::process::ExitStatus::from_raw(256),
                diagnostic.as_bytes(),
            );

            let message = error.to_string();
            for secret in ["swift-user", "swift-secret", "swift-query"] {
                assert!(!message.contains(secret), "{message}");
            }
            assert!(message.contains(kept), "{message}");
            assert_eq!(error.error_code(), "swift");
        }
    }

    #[test]
    fn a_swift_output_reader_that_panicked_is_an_internal_failure() {
        let reader = std::thread::spawn(|| -> std::io::Result<Vec<u8>> {
            panic!("reader panicked");
        });

        let error = joined_swift_output(reader, "Swift output reader failed").unwrap_err();

        assert_eq!(error.error_code(), "internal");
        assert!(
            error.to_string().contains("Swift output reader failed"),
            "{error}"
        );
    }

    #[cfg(unix)]
    fn write_executable(path: &Path, content: &str) {
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::write(path, content).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    fn swift_fixture_tarball() -> Vec<u8> {
        use std::io::Write as _;

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let content = b"// swift-tools-version: 6.0\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/Package.swift", content.as_slice())
                .unwrap();
            builder.finish().unwrap();
        }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&tar_data).unwrap();
        encoder.finish().unwrap()
    }

    fn write_padded_empty_config(path: &Path, size: usize) {
        let mut content = vec![b' '; size];
        content[0] = b'{';
        content[1] = b'}';
        std::fs::write(path, content).unwrap();
    }

    fn write_publish_fixture(project: &Path, files: &[&str]) {
        std::fs::write(
            project.join("package.json"),
            serde_json::json!({
                "name": "publisher",
                "version": "1.0.0",
                "files": files,
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(project.join("index.js"), "module.exports = {};").unwrap();
    }

    #[test]
    fn published_lpm_json_leaves_out_the_author_s_env_identity_and_sync_state() {
        // `LPM.JSON` or `lpm.jſon` is the project's lpm.json on a disk that
        // folds case, and ships as that one sanitized file, as it does when
        // `main` names it.
        for (spelling, manifest) in [
            ("lpm.json", None),
            (
                "lpm.json",
                Some(r#"{"name":"publisher","version":"1.0.0"}"#),
            ),
            ("LPM.JSON", None),
            (
                "LPM.JSON",
                Some(r#"{"name":"publisher","version":"1.0.0"}"#),
            ),
            (
                "lpm.j\u{17F}on",
                Some(r#"{"name":"publisher","version":"1.0.0"}"#),
            ),
            (
                "lpm.json",
                Some(r#"{"name":"publisher","version":"1.0.0","files":[],"main":"lpm.json"}"#),
            ),
        ] {
            let implicit = manifest.is_some();
            let project = tempfile::tempdir().unwrap();
            write_publish_fixture(project.path(), &["index.js"]);
            if let Some(manifest) = manifest {
                std::fs::write(project.path().join("package.json"), manifest).unwrap();
            }
            let original = r#"{"vault":"8c1f0d2e-6a35-4c1b-9f3e-2d7b5a1c9e40","vaultSync":{"personalVersion":3},"tasks":{"build":{"command":"tsc"}},"envSchema":{"vars":{"PORT":{"format":"port"}}}}"#;
            std::fs::write(project.path().join(spelling), original).unwrap();
            if !project.path().join("lpm.json").exists() {
                continue;
            }

            let prepared = prepare_publish_project(project.path(), false).unwrap();

            let decoder = flate2::read::GzDecoder::new(prepared.tarball_data.as_slice());
            let mut archive = tar::Archive::new(decoder);
            let mut packaged = Vec::new();
            for entry in archive.entries().unwrap() {
                let mut entry = entry.unwrap();
                let path = entry.path().unwrap().into_owned();
                if path.to_string_lossy().to_uppercase().to_lowercase() == "package/lpm.json" {
                    let mut content = String::new();
                    entry.read_to_string(&mut content).unwrap();
                    packaged.push((path, content));
                }
            }
            assert_eq!(packaged.len(), 1, "{spelling} {implicit}: {packaged:?}");
            assert_eq!(packaged[0].0, Path::new("package/lpm.json"), "{spelling}");
            let packaged: serde_json::Value = serde_json::from_str(&packaged[0].1).unwrap();
            assert_eq!(
                packaged,
                serde_json::json!({
                    "envSchema": {"vars": {"PORT": {"format": "port"}}},
                    "tasks": {"build": {"command": "tsc"}},
                }),
                "{spelling}"
            );
            assert_eq!(
                std::fs::read_to_string(project.path().join(spelling)).unwrap(),
                original
            );
        }
    }

    #[test]
    fn publish_flattens_filtered_schema_imports_without_changing_author_files_or_numbers() {
        use std::io::Read as _;
        let project = tempfile::tempdir().unwrap();
        write_publish_fixture(project.path(), &["index.js", "lpm.json"]);
        let original = r#"{"x-custom":{"number":1e400},"envSchema":{"extends":["base.json"],"overrides":{"VALUE":{"format":"integer","default":"5"}}}}"#;
        std::fs::write(project.path().join("lpm.json"), original).unwrap();
        let fragment = r#"{"vars":{"VALUE":{"format":"integer","default":"4"}}}"#;
        std::fs::write(project.path().join("base.json"), fragment).unwrap();
        let prepared = prepare_publish_project(project.path(), false).unwrap();
        let decoder = flate2::read::GzDecoder::new(prepared.tarball_data.as_slice());
        let mut archive = tar::Archive::new(decoder);
        let mut packaged = None;
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            assert_ne!(entry.path().unwrap(), Path::new("package/base.json"));
            if entry.path().unwrap() == Path::new("package/lpm.json") {
                let mut content = String::new();
                entry.read_to_string(&mut content).unwrap();
                packaged = Some(content);
            }
        }
        let packaged = packaged.unwrap();
        let fields: std::collections::BTreeMap<String, Box<serde_json::value::RawValue>> =
            serde_json::from_str(&packaged).unwrap();
        assert_eq!(fields["x-custom"].get(), r#"{"number":1e400}"#);
        let schema: lpm_env::EnvSchema = serde_json::from_str(fields["envSchema"].get()).unwrap();
        assert_eq!(schema.vars["VALUE"].default.as_deref(), Some("5"));
        assert!(!fields["envSchema"].get().contains("extends"));
        assert_eq!(
            std::fs::read_to_string(project.path().join("lpm.json")).unwrap(),
            original
        );
        assert_eq!(
            std::fs::read_to_string(project.path().join("base.json")).unwrap(),
            fragment
        );
    }

    #[test]
    fn publish_rejects_schema_fragments_replaced_after_resolution() {
        let project = tempfile::tempdir().unwrap();
        write_publish_fixture(project.path(), &["index.js", "lpm.json"]);
        std::fs::write(
            project.path().join("lpm.json"),
            r#"{"envSchema":{"extends":["base.json"]}}"#,
        )
        .unwrap();
        std::fs::write(project.path().join("base.json"), r#"{"vars":{"VALUE":{}}}"#).unwrap();
        let manifest = read_publish_manifest(project.path()).unwrap();
        let error =
            prepare_publish_project_from_manifest_with_hook(manifest, None, &[], false, || {
                std::fs::write(
                    project.path().join("base.json"),
                    r#"{"vars":{"REPLACED":{}}}"#,
                )
                .unwrap();
            })
            .err()
            .expect("a changed fragment must invalidate the archive")
            .to_string();
        assert!(
            error.contains("env.source_changed") && error.contains("base.json"),
            "{error}"
        );
    }

    #[test]
    fn lpm_config_at_the_16_mib_local_limit_is_accepted() {
        let project = tempfile::tempdir().unwrap();
        write_padded_empty_config(
            &project.path().join("lpm.config.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES as usize,
        );

        assert_eq!(
            read_optional_lpm_config(project.path()).unwrap(),
            Some(serde_json::json!({}))
        );
    }

    #[test]
    fn lpm_config_one_byte_over_the_16_mib_local_limit_is_rejected() {
        let project = tempfile::tempdir().unwrap();
        write_padded_empty_config(
            &project.path().join("lpm.config.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES as usize + 1,
        );

        let error = read_optional_lpm_config(project.path())
            .unwrap_err()
            .to_string();

        assert!(error.contains("16777216-byte limit"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn read_publish_manifest_rejects_a_linked_lpm_json() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"publisher","version":"1.0.0"}"#,
        )
        .unwrap();
        let external = root.path().join("external-lpm.json");
        std::fs::write(&external, r#"{"publish":{"registries":["npm"]}}"#).unwrap();
        std::os::unix::fs::symlink(&external, project.join("lpm.json")).unwrap();

        let error = read_publish_manifest(&project)
            .err()
            .expect("linked lpm.json must not be accepted")
            .to_string();

        assert!(
            error.contains("lpm.json") && error.contains("unsafe"),
            "{error}"
        );
    }

    // Windows refuses to rename a directory while it is open, so this
    // replacement cannot happen there; see `publish_common`'s
    // `an_open_tarball_source_root_keeps_its_directory_in_place`.
    #[cfg(unix)]
    #[test]
    fn selected_publish_project_cannot_be_replaced_before_manifest_open() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        let displaced = root.path().join("displaced");
        let replacement = root.path().join("replacement");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(&replacement).unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"selected","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            replacement.join("package.json"),
            r#"{"name":"replacement","version":"9.9.9"}"#,
        )
        .unwrap();

        let error = read_publish_manifest_with_selection_hook(&project, || {
            std::fs::rename(&project, &displaced).unwrap();
            std::fs::rename(&replacement, &project).unwrap();
        })
        .err()
        .expect("the selected project identity must remain stable")
        .to_string();

        assert!(
            error.contains("changed") && error.contains("retry"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn selected_publish_project_replaced_by_fifo_is_rejected_promptly() {
        use std::os::unix::ffi::OsStrExt as _;

        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        let displaced = root.path().join("displaced");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"selected","version":"1.0.0"}"#,
        )
        .unwrap();
        let project_for_worker = project.clone();
        let fifo_for_worker = project.clone();
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = read_publish_manifest_with_selection_hook(&project_for_worker, || {
                std::fs::rename(&project_for_worker, &displaced).unwrap();
                let path = std::ffi::CString::new(fifo_for_worker.as_os_str().as_bytes()).unwrap();
                assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            })
            .map(|_| ())
            .map_err(|error| error.to_string());
            sender.send(result).unwrap();
        });

        let result = match receiver.recv_timeout(std::time::Duration::from_secs(1)) {
            Ok(result) => result,
            Err(error) => {
                let writer = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&project)
                    .unwrap();
                drop(writer);
                let _ = receiver.recv_timeout(std::time::Duration::from_secs(1));
                worker.join().unwrap();
                panic!("publish root validation blocked on a FIFO: {error}");
            }
        };
        worker.join().unwrap();

        let error = result.expect_err("a FIFO cannot replace the selected publish directory");
        assert!(
            error.contains("changed") && error.contains("retry"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_optional_lpm_config_rejects_a_linked_file() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let external = root.path().join("external-lpm.config.json");
        std::fs::write(&external, r#"{"defaultConfig":{"theme":"private"}}"#).unwrap();
        std::os::unix::fs::symlink(&external, project.join("lpm.config.json")).unwrap();

        let error = read_optional_lpm_config(&project)
            .expect_err("linked lpm.config.json must not be accepted")
            .to_string();

        assert!(
            error.contains("lpm.config.json") && error.contains("unsafe"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn workspace_projection_rejects_a_linked_root_manifest() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        let project = workspace.join("packages/app");
        std::fs::create_dir_all(&project).unwrap();
        let external_manifest = root.path().join("external-package.json");
        std::fs::write(
            &external_manifest,
            r#"{
                "name":"workspace-root",
                "workspaces":["packages/*"],
                "catalogs":{"default":{"dep":"^1.0.0"}}
            }"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(&external_manifest, workspace.join("package.json")).unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{
                "name":"app",
                "version":"1.0.0",
                "dependencies":{"dep":"catalog:"}
            }"#,
        )
        .unwrap();
        let manifest = read_publish_manifest(&project).unwrap();

        let error = discover_workspace_for_publish(&project, &manifest)
            .expect_err("linked workspace metadata must not influence publish")
            .to_string();

        assert!(
            error.contains("package.json") && error.contains("safe"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn workspace_projection_rejects_a_fifo_root_manifest_promptly() {
        use std::os::unix::ffi::OsStrExt as _;

        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        let project = workspace.join("packages/app");
        std::fs::create_dir_all(&project).unwrap();
        let workspace_manifest = workspace.join("package.json");
        let encoded = std::ffi::CString::new(workspace_manifest.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(encoded.as_ptr(), 0o600) }, 0);
        std::fs::write(
            project.join("package.json"),
            r#"{
                "name":"app",
                "version":"1.0.0",
                "dependencies":{"dep":"workspace:*"}
            }"#,
        )
        .unwrap();
        let manifest = read_publish_manifest(&project).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = discover_workspace_for_publish(&project, &manifest)
                .map(|_| ())
                .map_err(|error| error.to_string());
            sender.send(result).unwrap();
        });

        let timely = receiver.recv_timeout(std::time::Duration::from_millis(250));
        let completed_without_blocking = timely.is_ok();
        let result = match timely {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                let writer = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&workspace_manifest)
                    .unwrap();
                drop(writer);
                receiver.recv().unwrap()
            }
            Err(error) => panic!("workspace discovery worker disconnected: {error}"),
        };
        worker.join().unwrap();

        assert!(
            completed_without_blocking,
            "workspace projection blocked on a FIFO root manifest"
        );
        assert!(
            result.is_err(),
            "a FIFO workspace manifest must be rejected"
        );
    }

    #[test]
    fn ecosystem_detection_ignores_files_missing_from_the_publish_artifact() {
        let (ecosystem, _) = detect_publish_ecosystem(&[], &[], None).unwrap();

        assert_eq!(ecosystem, "js");
    }

    #[test]
    fn publish_secret_scan_includes_uploaded_lpm_config_metadata() {
        let project = tempfile::tempdir().unwrap();
        let secret = format!("sk_{}_{}", "live", "F".repeat(24));
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"publisher","version":"1.0.0","files":["index.js"]}"#,
        )
        .unwrap();
        std::fs::write(project.path().join("index.js"), "module.exports = {};").unwrap();
        std::fs::write(
            project.path().join("lpm.config.json"),
            serde_json::json!({"defaultConfig":{"token": secret}}).to_string(),
        )
        .unwrap();

        let prepared = prepare_publish_project(project.path(), true).unwrap();
        let scan = prepared
            .secret_scan
            .expect("uploaded lpm.config.json metadata must be scanned");

        assert!(
            scan.matches
                .iter()
                .any(|finding| finding.description.contains("lpm.config.json"))
        );
    }

    #[test]
    fn packaged_lpm_config_bytes_match_the_validated_upload_metadata() {
        use std::io::Read as _;

        let project = tempfile::tempdir().unwrap();
        let original = r#"{"defaultConfig":{"theme":"validated"}}"#;
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"publisher","version":"1.0.0","files":["lpm.config.json"]}"#,
        )
        .unwrap();
        std::fs::write(project.path().join("lpm.config.json"), original).unwrap();
        let prepared = prepare_publish_project(project.path(), false).unwrap();

        let decoder = flate2::read::GzDecoder::new(prepared.tarball_data.as_slice());
        let mut archive = tar::Archive::new(decoder);
        let mut packaged = None;
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            if entry.path().unwrap() == Path::new("package/lpm.config.json") {
                let mut content = String::new();
                entry.read_to_string(&mut content).unwrap();
                packaged = Some(content);
                break;
            }
        }

        assert_eq!(
            (packaged.as_deref(), prepared.lpm_config),
            (
                Some(original),
                Some(serde_json::json!({"defaultConfig":{"theme":"validated"}}))
            )
        );
    }

    #[test]
    fn publish_rejects_lpm_config_replaced_after_validation() {
        let project = tempfile::tempdir().unwrap();
        let original = r#"{"defaultConfig":{"theme":"validated"}}"#;
        let replacement = r#"{"defaultConfig":{"theme":"replacement"}}"#;
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"publisher","version":"1.0.0","files":["lpm.config.json"]}"#,
        )
        .unwrap();
        std::fs::write(project.path().join("lpm.config.json"), original).unwrap();
        let manifest = read_publish_manifest(project.path()).unwrap();

        let error = match prepare_publish_project_from_manifest_with_hook(
            manifest,
            None,
            &[],
            false,
            || std::fs::write(project.path().join("lpm.config.json"), replacement).unwrap(),
        ) {
            Ok(_) => panic!("replaced lpm.config.json must be rejected"),
            Err(error) => error.to_string(),
        };

        assert!(
            error.contains("lpm.config.json") && error.contains("changed"),
            "{error}"
        );
    }

    #[test]
    fn publish_rejects_lpm_config_mismatch_after_the_first_comparison_chunk() {
        let project = tempfile::tempdir().unwrap();
        let mut original = vec![b' '; 128 * 1024];
        original[0] = b'{';
        original[1] = b'}';
        let mut replacement = original.clone();
        replacement[96 * 1024] = b'\n';
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"publisher","version":"1.0.0","files":["lpm.config.json"]}"#,
        )
        .unwrap();
        std::fs::write(project.path().join("lpm.config.json"), original).unwrap();
        let manifest = read_publish_manifest(project.path()).unwrap();

        let error =
            prepare_publish_project_from_manifest_with_hook(manifest, None, &[], false, || {
                std::fs::write(project.path().join("lpm.config.json"), replacement).unwrap()
            })
            .err()
            .expect("a later comparison chunk mismatch must be rejected")
            .to_string();

        assert!(
            error.contains("lpm.config.json") && error.contains("changed"),
            "{error}"
        );
    }

    #[test]
    fn publish_rejects_lpm_config_deleted_after_validation() {
        let project = tempfile::tempdir().unwrap();
        write_publish_fixture(project.path(), &["index.js", "lpm.config.json"]);
        std::fs::write(
            project.path().join("lpm.config.json"),
            r#"{"defaultConfig":{"theme":"validated"}}"#,
        )
        .unwrap();
        let manifest = read_publish_manifest(project.path()).unwrap();

        let error =
            prepare_publish_project_from_manifest_with_hook(manifest, None, &[], false, || {
                std::fs::remove_file(project.path().join("lpm.config.json")).unwrap()
            })
            .err()
            .expect("deleting validated lpm.config.json must invalidate preparation")
            .to_string();

        assert!(
            error.contains("lpm.config.json") && error.contains("changed"),
            "{error}"
        );
    }

    #[test]
    fn publish_rejects_lpm_config_created_after_absence_was_observed() {
        let project = tempfile::tempdir().unwrap();
        write_publish_fixture(project.path(), &["index.js", "lpm.config.json"]);
        let manifest = read_publish_manifest(project.path()).unwrap();

        let error =
            prepare_publish_project_from_manifest_with_hook(manifest, None, &[], false, || {
                std::fs::write(
                    project.path().join("lpm.config.json"),
                    r#"{"defaultConfig":{"theme":"late"}}"#,
                )
                .unwrap()
            })
            .err()
            .expect("late lpm.config.json creation must invalidate preparation")
            .to_string();

        assert!(
            error.contains("lpm.config.json") && error.contains("changed"),
            "{error}"
        );
    }

    #[test]
    fn publish_rejects_lpm_json_replaced_after_target_selection() {
        let project = tempfile::tempdir().unwrap();
        write_publish_fixture(project.path(), &["index.js", "lpm.json"]);
        std::fs::write(
            project.path().join("lpm.json"),
            r#"{"publish":{"registries":["npm"]}}"#,
        )
        .unwrap();
        let manifest = read_publish_manifest(project.path()).unwrap();

        let error =
            prepare_publish_project_from_manifest_with_hook(manifest, None, &[], false, || {
                std::fs::write(
                    project.path().join("lpm.json"),
                    r#"{"publish":{"registries":["lpm"]}}"#,
                )
                .unwrap()
            })
            .err()
            .expect("replacing selected lpm.json must invalidate preparation")
            .to_string();

        assert!(
            error.contains("lpm.json") && error.contains("changed"),
            "{error}"
        );
    }

    #[test]
    fn publish_rejects_lpm_json_deleted_after_target_selection() {
        let project = tempfile::tempdir().unwrap();
        write_publish_fixture(project.path(), &["index.js", "lpm.json"]);
        std::fs::write(
            project.path().join("lpm.json"),
            r#"{"publish":{"registries":["npm"]}}"#,
        )
        .unwrap();
        let manifest = read_publish_manifest(project.path()).unwrap();

        let error =
            prepare_publish_project_from_manifest_with_hook(manifest, None, &[], false, || {
                std::fs::remove_file(project.path().join("lpm.json")).unwrap()
            })
            .err()
            .expect("deleting selected lpm.json must invalidate preparation")
            .to_string();

        assert!(
            error.contains("lpm.json") && error.contains("changed"),
            "{error}"
        );
    }

    #[test]
    fn publish_rejects_lpm_json_created_after_absence_was_observed() {
        let project = tempfile::tempdir().unwrap();
        write_publish_fixture(project.path(), &["index.js", "lpm.json"]);
        let manifest = read_publish_manifest(project.path()).unwrap();

        let error =
            prepare_publish_project_from_manifest_with_hook(manifest, None, &[], false, || {
                std::fs::write(
                    project.path().join("lpm.json"),
                    r#"{"publish":{"registries":["npm"]}}"#,
                )
                .unwrap()
            })
            .err()
            .expect("late lpm.json creation must invalidate preparation")
            .to_string();

        assert!(
            error.contains("lpm.json") && error.contains("changed"),
            "{error}"
        );
    }

    #[test]
    fn publish_readme_metadata_uses_the_replacement_bytes_that_are_archived() {
        let project = tempfile::tempdir().unwrap();
        write_publish_fixture(project.path(), &["index.js", "README.md"]);
        std::fs::write(project.path().join("README.md"), "selected readme").unwrap();
        let manifest = read_publish_manifest(project.path()).unwrap();

        let prepared =
            prepare_publish_project_from_manifest_with_hook(manifest, None, &[], false, || {
                std::fs::write(project.path().join("README.md"), "archived readme").unwrap()
            })
            .unwrap();

        assert_eq!(prepared.readme.as_deref(), Some("archived readme"));
    }

    #[test]
    fn publish_readme_metadata_is_absent_when_the_archive_has_no_readme() {
        let project = tempfile::tempdir().unwrap();
        write_publish_fixture(project.path(), &["index.js", "README.md"]);
        std::fs::write(project.path().join("README.md"), "selected readme").unwrap();
        let manifest = read_publish_manifest(project.path()).unwrap();

        let prepared =
            prepare_publish_project_from_manifest_with_hook(manifest, None, &[], false, || {
                std::fs::remove_file(project.path().join("README.md")).unwrap()
            })
            .unwrap();

        assert_eq!(prepared.readme, None);
    }

    #[test]
    fn stage_preparation_rejects_invalid_authored_package_skills() {
        let project = tempfile::tempdir().unwrap();
        write_publish_fixture(project.path(), &["index.js"]);
        std::fs::create_dir_all(project.path().join("lpm-skills")).unwrap();
        std::fs::write(
            project.path().join("lpm-skills/invalid.md"),
            "not a valid authored package skill",
        )
        .unwrap();

        let error = prepare_publish_project(project.path(), false)
            .err()
            .expect("stage preparation must validate authored skills")
            .to_string();

        assert!(error.contains("skills validation failed"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn swift_manifest_inspection_does_not_inherit_the_publish_process_environment() {
        let fixture = swift_fixture_tarball();
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("swift-environment");
        write_executable(
            &executable,
            "#!/bin/sh\nprintf '{\"description\":\"%s\"}' \"$HOME\"\n",
        );
        let ambient_home = std::env::var("HOME").unwrap();

        let manifest = dump_swift_manifest_from_publish_artifact_with_command(
            &fixture,
            executable.as_os_str(),
            std::time::Duration::from_secs(1),
            128,
        )
        .unwrap();

        assert_ne!(
            manifest
                .get("description")
                .and_then(serde_json::Value::as_str),
            Some(ambient_home.as_str())
        );
    }

    #[cfg(unix)]
    #[test]
    fn swift_manifest_inspection_cannot_read_files_outside_the_publish_snapshot() {
        let fixture = swift_fixture_tarball();
        let directory = tempfile::tempdir().unwrap();
        let secret = directory.path().join("ambient-secret.txt");
        std::fs::write(&secret, "must-not-be-readable").unwrap();
        let executable = directory.path().join("swift-filesystem");
        write_executable(
            &executable,
            &format!(
                "#!/bin/sh\nset -eu\nsecret=$(cat '{}')\nprintf '{{\"description\":\"%s\"}}' \"$secret\"\n",
                secret.display()
            ),
        );

        let manifest = dump_swift_manifest_from_publish_artifact_with_command(
            &fixture,
            executable.as_os_str(),
            std::time::Duration::from_secs(1),
            128,
        );

        assert!(manifest.is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn swift_manifest_inspection_cannot_open_network_connections() {
        let fixture = swift_fixture_tarball();
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("swift-network");
        write_executable(
            &executable,
            &format!("#!/bin/sh\nset -eu\n/usr/bin/nc -z -w 1 127.0.0.1 {port}\nprintf '{{}}'\n"),
        );

        let manifest = dump_swift_manifest_from_publish_artifact_with_command(
            &fixture,
            executable.as_os_str(),
            std::time::Duration::from_secs(2),
            128,
        );

        assert!(manifest.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn swift_manifest_inspection_rejects_output_over_the_limit() {
        let fixture = swift_fixture_tarball();
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("swift-output");
        write_executable(
            &executable,
            "#!/bin/sh\nprintf '{\"payload\":\"'\nhead -c 1024 /dev/zero | tr '\\000' x\nprintf '\"}'\n",
        );

        let manifest = dump_swift_manifest_from_publish_artifact_with_command(
            &fixture,
            executable.as_os_str(),
            std::time::Duration::from_secs(1),
            128,
        );

        assert!(manifest.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_swift_manifest_inspection_says_how_swift_ended() {
        let fixture = swift_fixture_tarball();
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("swift-fails");
        write_executable(
            &executable,
            "#!/bin/sh\necho 'error: invalid manifest' >&2\nexit 3\n",
        );

        let error = dump_swift_manifest_from_publish_artifact_with_command(
            &fixture,
            executable.as_os_str(),
            std::time::Duration::from_secs(10),
            128,
        )
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("exit status: 3: error: invalid manifest"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn swift_manifest_inspection_stops_a_stalled_process_at_the_timeout() {
        let fixture = swift_fixture_tarball();
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("swift-timeout");
        write_executable(&executable, "#!/bin/sh\nsleep 30\nprintf '{}'\n");
        let started = std::time::Instant::now();

        let error = dump_swift_manifest_from_publish_artifact_with_command(
            &fixture,
            executable.as_os_str(),
            std::time::Duration::from_millis(20),
            128,
        )
        .unwrap_err();
        let elapsed = started.elapsed();

        assert!(error.to_string().contains("timeout after"), "{error}");
        assert!(
            elapsed < std::time::Duration::from_secs(15),
            "timed-out inspector returned after {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn swift_manifest_inspection_returns_at_the_timeout_when_a_survivor_holds_its_output() {
        let fixture = swift_fixture_tarball();
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("swift-survivor");
        // A grandchild in a session of its own, reparented before the
        // timeout, escapes both the group kill and the descendant snapshot
        // and keeps the inspector's output open for 10 s.
        write_executable(
            &executable,
            "#!/usr/bin/perl\nuse POSIX ();\ndefined(my $child = fork) or die;\nif ($child == 0) {\n  POSIX::setsid();\n  defined(my $grandchild = fork) or die;\n  if ($grandchild == 0) { sleep 10; exit 0 }\n  exit 0;\n}\nwaitpid($child, 0);\nsleep 30;\n",
        );
        let started = std::time::Instant::now();

        let error = dump_swift_manifest_from_publish_artifact_with_command(
            &fixture,
            executable.as_os_str(),
            std::time::Duration::from_millis(500),
            128,
        )
        .unwrap_err();
        let elapsed = started.elapsed();

        assert!(error.to_string().contains("timeout after"), "{error}");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "timed-out inspector returned after {elapsed:?}"
        );
    }

    #[test]
    fn swift_manifest_inspection_allows_a_cold_module_cache_build() {
        assert!(SWIFT_MANIFEST_INSPECTION_TIMEOUT >= std::time::Duration::from_secs(120));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn swift_manifest_inspection_reaps_compiler_groups_after_success() {
        let fixture = swift_fixture_tarball();
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("swift-child-group");
        write_executable(
            &executable,
            "#!/usr/bin/python3\nimport json, os, subprocess\nchild = subprocess.Popen(['/bin/sleep', '30'], process_group=0)\nprint(json.dumps({'parent': os.getpid(), 'child': child.pid, 'group': os.getpgid(child.pid)}), flush=True)\n",
        );
        let manifest = dump_swift_manifest_from_publish_artifact_with_command(
            &fixture,
            executable.as_os_str(),
            std::time::Duration::from_secs(2),
            256,
        )
        .unwrap();
        let pid = i32::try_from(manifest["child"].as_u64().unwrap()).unwrap();
        let stopped = || match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat
                .rsplit_once(") ")
                .is_some_and(|(_, fields)| fields.starts_with('Z') || fields.starts_with('X')),
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while !stopped() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let child_stopped = stopped();
        if !child_stopped {
            // SAFETY: this PID was created by our isolated inspector and is
            // still running. Clean it up even when the regression fails.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        assert_eq!(manifest["group"], manifest["parent"]);
        assert!(
            child_stopped,
            "compiler child outlived successful inspection"
        );
    }

    #[cfg(unix)]
    #[test]
    fn swift_manifest_inspection_rejects_deep_archives_before_starting_swift() {
        use std::io::Write as _;

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut path = String::from("package/");
            path.push_str(&"a/".repeat(256));
            path.push_str("Package.swift");
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, &path, std::io::empty())
                .unwrap();
            builder.finish().unwrap();
        }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&tar_data).unwrap();
        let archive = encoder.finish().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("swift-marker");
        let marker = directory.path().join("started");
        write_executable(
            &executable,
            &format!("#!/bin/sh\ntouch '{}'\nprintf '{{}}'\n", marker.display()),
        );

        let manifest = dump_swift_manifest_from_publish_artifact_with_command(
            &archive,
            executable.as_os_str(),
            std::time::Duration::from_secs(1),
            128,
        );

        assert!(manifest.is_err());
        assert!(
            !marker.exists(),
            "Swift started for a rejected deep archive"
        );
    }

    #[test]
    fn an_lpm_json_value_of_the_wrong_type_is_named_by_its_field_without_the_value() {
        for content in [
            r#"{"publish":{"registries":"https://json-user:json-secret@registry.test/?a=json-query, expected json-tail"}}"#,
            r#"{"publish":{"npm":{"access":["https://json-user:json-secret@registry.test/"]}}}"#,
        ] {
            let parse_error = lpm_json::parse_lpm_json(content).unwrap_err();

            let refusal = lpm_json_refusal(content, parse_error);

            for secret in ["json-user", "json-secret", "json-query", "json-tail"] {
                assert!(!refusal.contains(secret), "{refusal}");
            }
            assert!(
                refusal.starts_with("invalid lpm.json data at publish."),
                "{refusal}"
            );
            assert!(refusal.contains("expected a"), "{refusal}");
        }
    }

    #[test]
    fn an_lpm_json_syntax_error_keeps_the_parser_s_message() {
        let content = r#"{"publish":"#;
        let parse_error = lpm_json::parse_lpm_json(content).unwrap_err();

        assert_eq!(lpm_json_refusal(content, parse_error.clone()), parse_error);
    }

    #[test]
    fn missing_name_or_version_error_includes_manifest_path() {
        let dir = tempfile::tempdir().unwrap();
        let member = dir.path().join("packages/alpha");
        std::fs::create_dir_all(&member).unwrap();
        let manifest_path = member.join("package.json");

        std::fs::write(&manifest_path, r#"{"name":"alpha"}"#).unwrap();
        let missing_version = read_publish_manifest(&member)
            .err()
            .expect("missing version must fail")
            .to_string();
        let manifest_display = manifest_path.display().to_string();
        assert!(
            missing_version.contains(&manifest_display)
                || missing_version
                    .replace('\\', "/")
                    .contains("packages/alpha/package.json"),
            "missing version error should include manifest path: {missing_version}"
        );

        std::fs::write(&manifest_path, r#"{"version":"1.0.0"}"#).unwrap();
        let missing_name = read_publish_manifest(&member)
            .err()
            .expect("missing name must fail")
            .to_string();
        assert!(
            missing_name.contains(&manifest_display)
                || missing_name
                    .replace('\\', "/")
                    .contains("packages/alpha/package.json"),
            "missing name error should include manifest path: {missing_name}"
        );
    }

    #[test]
    fn swift_detection_does_not_override_explicit_js_ecosystem() {
        let files = vec![publish_common::TarballFile {
            path: "Package.swift".to_string(),
            size: 10,
        }];
        let lpm_config = serde_json::json!({ "ecosystem": "js" });
        let (ecosystem, manifest) =
            detect_publish_ecosystem(&[], &files, Some(&lpm_config)).unwrap();
        assert_eq!(ecosystem, "js");
        assert!(manifest.is_none());

        let (ecosystem_npm, manifest_npm) = detect_publish_ecosystem_for_targets(
            &[],
            &files,
            None,
            &serde_json::json!({"name": "rn-plugin", "version": "1.0.0"}),
            false,
        )
        .unwrap();
        assert_eq!(ecosystem_npm, "js");
        assert!(manifest_npm.is_none());

        let (ecosystem_js_entry, manifest_js_entry) = detect_publish_ecosystem_for_targets(
            &[],
            &files,
            None,
            &serde_json::json!({"name": "rn-plugin", "version": "1.0.0", "main": "./dist/index.js"}),
            true,
        )
        .unwrap();
        assert_eq!(ecosystem_js_entry, "js");
        assert!(manifest_js_entry.is_none());
    }

    #[test]
    fn publish_adds_the_root_license_to_a_member_without_one() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("LICENSE"), "MIT License\n").unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r#"{"name":"member-a","version":"1.0.0","license":"MIT","main":"index.js","files":["index.js"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/a/index.js"), "module.exports = 1;\n").unwrap();

        let prepared = prepare_publish_project(&root.join("packages/a"), true).unwrap();
        let paths: Vec<&str> = prepared
            .tarball_files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert!(
            paths.contains(&"LICENSE"),
            "root LICENSE must be listed in tarball files for a member without one: {paths:?}"
        );
    }

    #[test]
    fn publish_keeps_a_members_own_license() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("LICENSE"), "ROOT LICENSE\n").unwrap();
        std::fs::write(root.join("LICENCE.txt"), "ROOT LICENCE EXTRA\n").unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r#"{"name":"member-a","version":"1.0.0","license":"Apache-2.0","main":"index.js","files":["index.js"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/a/LICENSE.md"), "MEMBER LICENSE\n").unwrap();
        std::fs::write(root.join("packages/a/index.js"), "module.exports = 1;\n").unwrap();

        let prepared = prepare_publish_project(&root.join("packages/a"), true).unwrap();
        let paths: Vec<&str> = prepared
            .tarball_files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert!(paths.contains(&"LICENSE.md"), "{paths:?}");
        assert!(
            !paths.contains(&"LICENSE") && !paths.contains(&"LICENCE.txt"),
            "member with its own license must not pull in workspace root license files: {paths:?}"
        );
    }

    #[test]
    fn publish_root_license_fallback_secret_scans_and_ignores_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r#"{"name":"member-a","version":"1.0.0","license":"MIT","main":"index.js","files":["index.js"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/a/index.js"), "module.exports = 1;\n").unwrap();

        // Secret inside root LICENSE must be scanned and flagged.
        std::fs::write(
            root.join("LICENSE"),
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
        )
        .unwrap();
        let prepared = prepare_publish_project(&root.join("packages/a"), true).unwrap();
        let scan = prepared.secret_scan.as_ref().expect("secret scan must run");
        assert!(
            !scan.matches.is_empty(),
            "root LICENSE fallback must be scanned for secrets"
        );

        // Symlinked root LICENSE must not be followed.
        #[cfg(unix)]
        {
            std::fs::remove_file(root.join("LICENSE")).unwrap();
            let secret_outside = dir.path().join("outside-secret.txt");
            std::fs::write(&secret_outside, "outside-secret").unwrap();
            std::os::unix::fs::symlink(&secret_outside, root.join("LICENSE")).unwrap();

            let prepared = prepare_publish_project(&root.join("packages/a"), true).unwrap();
            let paths: Vec<&str> = prepared
                .tarball_files
                .iter()
                .map(|f| f.path.as_str())
                .collect();
            assert!(
                !paths.contains(&"LICENSE"),
                "symlinked root LICENSE must not be included: {paths:?}"
            );
        }
    }

    #[test]
    fn publish_root_license_fallback_skips_gitignored_and_arbitrary_license_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(root.join(".gitignore"), "LICENSE.txt\n").unwrap();
        std::fs::write(root.join("LICENSE"), "MIT License\n").unwrap();
        std::fs::write(root.join("LICENSE.txt"), "IGNORED LICENSE\n").unwrap();
        std::fs::write(root.join("license_key.txt"), "SECRET-KEY\n").unwrap();
        std::fs::write(root.join("license-checker.json"), "{}\n").unwrap();
        std::fs::write(root.join("license.config.js"), "module.exports = {};\n").unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r#"{"name":"member-a","version":"1.0.0","license":"MIT","main":"index.js","files":["index.js"]}"#,
        )
        .unwrap();
        // A member-local `LICENSE-MIT` that is NOT selected by `files` must NOT block root LICENSE fallback.
        std::fs::write(root.join("packages/a/LICENSE-MIT"), "UNSELECTED\n").unwrap();
        std::fs::write(root.join("packages/a/index.js"), "module.exports = 1;\n").unwrap();

        let prepared = prepare_publish_project(&root.join("packages/a"), true).unwrap();
        let paths: Vec<&str> = prepared
            .tarball_files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert!(
            paths.contains(&"LICENSE"),
            "root LICENSE should be included: {paths:?}"
        );
        assert!(
            !paths.contains(&"LICENSE.txt"),
            "gitignored root LICENSE.txt must be skipped: {paths:?}"
        );
        assert!(!paths.contains(&"license_key.txt"), "{paths:?}");
        assert!(!paths.contains(&"license-checker.json"), "{paths:?}");
        assert!(!paths.contains(&"license.config.js"), "{paths:?}");
    }

    #[test]
    fn publish_config_directory_prefers_member_license_and_falls_back_to_root_license() {
        // Case 1: member has its own LICENSE while dist/ does not -> ship member's LICENSE, not root's.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/a/dist")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("LICENSE"), "ROOT LICENSE\n").unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r#"{"name":"member-a","version":"1.0.0","publishConfig":{"directory":"dist"}}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/a/LICENSE"), "MEMBER OWN LICENSE\n").unwrap();
        std::fs::write(
            root.join("packages/a/dist/package.json"),
            r#"{"name":"member-a","version":"1.0.0","license":"MIT","main":"index.js","files":["index.js"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/dist/index.js"),
            "module.exports = 1;\n",
        )
        .unwrap();

        let prepared = prepare_publish_project(&root.join("packages/a"), true).unwrap();
        let mut license_content = None;
        lpm_extractor::visit_tar_archive(
            flate2::read::GzDecoder::new(prepared.tarball_data.as_slice()),
            lpm_extractor::TarArchiveLimits::new(64),
            |mut entry| {
                if entry.path() == Path::new("package/LICENSE") {
                    let mut buf = String::new();
                    entry.read_to_string(&mut buf).map_err(LpmError::Io)?;
                    license_content = Some(buf);
                }
                Ok(std::ops::ControlFlow::<()>::Continue(()))
            },
        )
        .unwrap();
        assert_eq!(
            license_content.as_deref(),
            Some("MEMBER OWN LICENSE\n"),
            "publishConfig.directory must prefer member's own LICENSE over workspace root LICENSE"
        );

        // Case 2: neither dist/ nor member dir has a LICENSE -> fall back to workspace root LICENSE.
        std::fs::remove_file(root.join("packages/a/LICENSE")).unwrap();
        let prepared_fallback = prepare_publish_project(&root.join("packages/a"), true).unwrap();
        let mut fallback_content = None;
        lpm_extractor::visit_tar_archive(
            flate2::read::GzDecoder::new(prepared_fallback.tarball_data.as_slice()),
            lpm_extractor::TarArchiveLimits::new(64),
            |mut entry| {
                if entry.path() == Path::new("package/LICENSE") {
                    let mut buf = String::new();
                    entry.read_to_string(&mut buf).map_err(LpmError::Io)?;
                    fallback_content = Some(buf);
                }
                Ok(std::ops::ControlFlow::<()>::Continue(()))
            },
        )
        .unwrap();
        assert_eq!(
            fallback_content.as_deref(),
            Some("ROOT LICENSE\n"),
            "projected member without its own LICENSE must fall back to workspace root LICENSE"
        );
    }

    #[test]
    fn publish_skips_root_license_fallback_when_member_has_license_directory() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/a/license")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("LICENSE"), "MIT License\n").unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r#"{"name":"member-a","version":"1.0.0","main":"index.js"}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/a/index.js"), "module.exports = 1;\n").unwrap();
        std::fs::write(root.join("packages/a/license/info.txt"), "info\n").unwrap();

        let prepared = prepare_publish_project(&root.join("packages/a"), true).expect(
            "member with license/ directory must publish by skipping colliding root LICENSE",
        );
        let paths: Vec<&str> = prepared
            .tarball_files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert!(paths.contains(&"license/info.txt"), "{paths:?}");
        assert!(
            !paths.contains(&"LICENSE"),
            "colliding workspace root LICENSE fallback must be skipped: {paths:?}"
        );
    }

    #[test]
    fn publish_skips_projected_member_license_when_dist_has_license_directory() {
        // When a projected package has `packages/a/LICENSE` and `dist/license/info.txt`,
        // fallback injection skips the colliding `LICENSE` cleanly and does NOT
        // substitute the workspace root's `LICENSE`.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/a/dist/license")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("LICENSE"), "ROOT LICENSE\n").unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r#"{"name":"member-a","version":"1.0.0","publishConfig":{"directory":"dist"}}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/a/LICENSE"), "MEMBER MIT\n").unwrap();
        std::fs::write(
            root.join("packages/a/dist/package.json"),
            r#"{"name":"member-a","version":"1.0.0","main":"index.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/dist/index.js"),
            "module.exports = 1;\n",
        )
        .unwrap();
        std::fs::write(root.join("packages/a/dist/license/info.txt"), "info\n").unwrap();

        let prepared = prepare_publish_project(&root.join("packages/a"), true).expect(
            "projected member with dist/license/ must publish cleanly by skipping colliding LICENSE",
        );
        let paths: Vec<&str> = prepared
            .tarball_files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert!(paths.contains(&"license/info.txt"), "{paths:?}");
        assert!(
            !paths.contains(&"LICENSE"),
            "colliding projected license must be skipped without substituting root LICENSE: {paths:?}"
        );
    }

    #[test]
    fn publish_skips_root_license_fallback_when_member_has_multi_dot_license() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/a")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("LICENSE"), "ROOT LICENSE\n").unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r#"{"name":"member-a","version":"1.0.0","main":"index.js","files":["index.js"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/a/LICENSE.MIT.txt"), "MEMBER MIT\n").unwrap();
        std::fs::write(root.join("packages/a/index.js"), "module.exports = 1;\n").unwrap();

        let prepared = prepare_publish_project(&root.join("packages/a"), true).unwrap();
        let paths: Vec<&str> = prepared
            .tarball_files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert!(paths.contains(&"LICENSE.MIT.txt"), "{paths:?}");
        assert!(
            !paths.contains(&"LICENSE"),
            "member with LICENSE.MIT.txt must not also receive workspace root LICENSE: {paths:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn publish_projected_package_fails_closed_on_unreadable_license_and_keeps_member_license_past_npmignore()
     {
        use std::os::unix::fs::PermissionsExt as _;

        if lpm_common::current_uid() == 0 {
            return;
        }
        struct RestorePerms(std::path::PathBuf);
        impl Drop for RestorePerms {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o644));
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/a/dist")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("LICENSE"), "ROOT LICENSE\n").unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r#"{"name":"member-a","version":"1.0.0","publishConfig":{"directory":"dist"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/dist/package.json"),
            r#"{"name":"member-a","version":"1.0.0","main":"index.js"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/dist/index.js"),
            "module.exports = 1;\n",
        )
        .unwrap();

        // Case 1: unreadable member LICENSE (0000) must fail closed naming the path,
        // never silently substituting the workspace root LICENSE.
        let member_license = root.join("packages/a/LICENSE");
        std::fs::write(&member_license, "MEMBER SECRET\n").unwrap();
        std::fs::set_permissions(&member_license, std::fs::Permissions::from_mode(0o000)).unwrap();
        let _restore = RestorePerms(member_license.clone());

        let err = prepare_publish_project(&root.join("packages/a"), true)
            .err()
            .expect("unreadable member LICENSE must fail closed")
            .to_string();
        assert!(
            err.contains("LICENSE"),
            "error must name unreadable license file path: {err}"
        );
        drop(_restore);

        // Case 2: member's `.npmignore` containing `*` + `!dist` must NOT
        // suppress the member's own `LICENSE` and substitute the workspace root
        // `LICENSE`, while non-license files like `license.key` are never shipped.
        std::fs::write(&member_license, "MEMBER OWN LICENSE\n").unwrap();
        std::fs::write(root.join("packages/a/.npmignore"), "*\n!dist\n").unwrap();
        std::fs::write(root.join("packages/a/license.key"), "PRIVATE-KEY\n").unwrap();
        let prepared = prepare_publish_project(&root.join("packages/a"), true).unwrap();
        let paths: Vec<&str> = prepared
            .tarball_files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert!(paths.contains(&"LICENSE"), "{paths:?}");
        assert!(
            !paths.contains(&"license.key"),
            "non-document license.key must never be shipped: {paths:?}"
        );
        let mut shipped_license = None;
        lpm_extractor::visit_tar_archive(
            flate2::read::GzDecoder::new(prepared.tarball_data.as_slice()),
            lpm_extractor::TarArchiveLimits::new(64),
            |mut entry| {
                if entry.path() == Path::new("package/LICENSE") {
                    let mut buf = String::new();
                    entry.read_to_string(&mut buf).map_err(LpmError::Io)?;
                    shipped_license = Some(buf);
                }
                Ok(std::ops::ControlFlow::<()>::Continue(()))
            },
        )
        .unwrap();
        assert_eq!(
            shipped_license.as_deref(),
            Some("MEMBER OWN LICENSE\n"),
            ".npmignore must not suppress member's own LICENSE or substitute workspace root LICENSE"
        );

        // Case 3: member's `.gitignore` ignores a draft license file in projected
        // `source_dir` -> skipped, while non-ignored SPDX licenses (`LICENSE.Apache-2.0`)
        // ARE shipped and never replaced by workspace root `LICENSE`.
        std::fs::remove_file(&member_license).unwrap();
        std::fs::write(
            root.join("packages/a/.gitignore"),
            "LICENSE.draft.txt\nlicense.private.txt\n",
        )
        .unwrap();
        std::fs::write(root.join("packages/a/LICENSE.draft.txt"), "DRAFT\n").unwrap();
        std::fs::write(root.join("packages/a/license.private.txt"), "PRIVATE\n").unwrap();
        std::fs::write(root.join("packages/a/LICENSE.Apache-2.0"), "APACHE 2.0\n").unwrap();
        let prepared_spdx = prepare_publish_project(&root.join("packages/a"), true).unwrap();
        let spdx_paths: Vec<&str> = prepared_spdx
            .tarball_files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        assert!(spdx_paths.contains(&"LICENSE.Apache-2.0"), "{spdx_paths:?}");
        assert!(
            !spdx_paths.contains(&"LICENSE.draft.txt"),
            "gitignored projected license must be skipped: {spdx_paths:?}"
        );
        assert!(
            !spdx_paths.contains(&"license.private.txt"),
            "gitignored license.private.txt must be skipped: {spdx_paths:?}"
        );
        assert!(
            !spdx_paths.contains(&"LICENSE"),
            "member with LICENSE.Apache-2.0 must not also receive workspace root LICENSE: {spdx_paths:?}"
        );
    }

    #[test]
    fn publish_preserves_spdx_and_copying_lesser_member_licenses_without_root_fallback() {
        for member_license in ["LICENSE.Apache-2.0", "COPYING.LESSER"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            std::fs::create_dir_all(root.join("packages/a")).unwrap();
            std::fs::write(
                root.join("package.json"),
                r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
            )
            .unwrap();
            std::fs::write(root.join("LICENSE"), "ROOT LICENSE\n").unwrap();
            std::fs::write(
                root.join("packages/a/package.json"),
                r#"{"name":"member-a","version":"1.0.0","main":"index.js","files":["index.js"]}"#,
            )
            .unwrap();
            std::fs::write(
                root.join("packages/a").join(member_license),
                "MEMBER LICENSE\n",
            )
            .unwrap();
            std::fs::write(root.join("packages/a/index.js"), "module.exports = 1;\n").unwrap();

            let prepared = prepare_publish_project(&root.join("packages/a"), true).unwrap();
            let paths: Vec<&str> = prepared
                .tarball_files
                .iter()
                .map(|f| f.path.as_str())
                .collect();
            assert!(
                paths.contains(&member_license),
                "member license {member_license} must be packed: {paths:?}"
            );
            assert!(
                !paths.contains(&"LICENSE"),
                "member with {member_license} must not also receive workspace root LICENSE: {paths:?}"
            );
        }
    }

    #[test]
    fn discover_workspace_for_publish_uses_projected_source_dir_for_workspace_deps() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("packages/core")).unwrap();
        std::fs::create_dir_all(root.join("packages/a/dist")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"core","version":"2.3.4"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r#"{"name":"member-a","version":"1.0.0","publishConfig":{"directory":"dist"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/dist/package.json"),
            r#"{"name":"member-a","version":"1.0.0","main":"index.js","dependencies":{"core":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/dist/index.js"),
            "module.exports = 1;\n",
        )
        .unwrap();

        let prepared = prepare_publish_project(&root.join("packages/a"), true).expect(
            "projected package with workspace:* dep must discover workspace via source_dir",
        );
        let pkg: serde_json::Value =
            serde_json::from_slice(prepared.package_json_bytes.as_deref().unwrap()).unwrap();
        assert_eq!(pkg["dependencies"]["core"], "2.3.4");
    }
}
