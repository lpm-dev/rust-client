mod publication;

use super::arguments::Scope;
use lpm_common::LpmError;
use std::path::Path;

/// Where `lpm env generate` writes without `--out-dir`, at the project root.
pub(super) const DEFAULT_OUT_DIR: &str = "env.generated";

pub(super) fn run(
    project: &Path,
    environment: Option<&str>,
    scope: &Scope,
    output: &Path,
    adapter: lpm_env_codegen::Adapter,
    check: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let result = generate(project, environment, scope, output, adapter, check);
    match result {
        Ok((identity, canonical)) => {
            if json_output {
                println!(
                    "{}",
                    serde_json::json!({"command":"env.generate","success":true,"check":check,"directory":output,"identity":identity,"context":{"environment":canonical,"stage":scope.stage.unwrap_or_default(),"service":scope.service},"files":lpm_env_codegen::OWNED_FILES})
                );
            } else {
                println!(
                    "{}",
                    if check {
                        "Generated env modules are current"
                    } else {
                        "Generated typed server and client env modules"
                    }
                );
            }
            Ok(())
        }
        Err(error) => {
            if json_output {
                println!(
                    "{}",
                    serde_json::json!({"command":"env.generate","success":false,"check":check,"diagnostics":[error.diagnostic()]})
                );
                Err(LpmError::ExitCode(1))
            } else {
                Err(LpmError::EnvGeneration {
                    reason: error.to_string(),
                    help: error.recovery_hint(),
                })
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("{0}")]
    Code(&'static str),
    #[error("env.generate_configuration: {0}")]
    Configuration(String),
    #[error(transparent)]
    Schema(lpm_env_source::SourceError),
    #[error("env.generate_invalid_context: {0}")]
    Context(String),
    #[error("env.generate_unowned_directory: {issue} {entry:?}")]
    Ownership { entry: String, issue: &'static str },
    #[error(transparent)]
    Generate(#[from] lpm_env_codegen::GenerateError),
    #[error("env.generate_recovery_required: retained transaction at {directory:?}")]
    Recovery { directory: std::path::PathBuf },
}

impl Error {
    fn code(&self) -> String {
        match self {
            Self::Recovery { .. } => "env.generate_recovery_required".into(),
            Self::Configuration(_) => "env.generate_configuration".into(),
            Self::Schema(error) => error.diagnostic.code.into(),
            Self::Context(_) => "env.generate_invalid_context".into(),
            Self::Ownership { .. } => "env.generate_unowned_directory".into(),
            _ => self.to_string(),
        }
    }
    fn diagnostic(&self) -> serde_json::Value {
        let mut diagnostic = match self {
            Self::Schema(error) => serde_json::json!(error.diagnostic),
            Self::Configuration(message) | Self::Context(message) => {
                serde_json::json!({"code":self.code(), "source":"lpm.json", "message":message})
            }
            Self::Ownership { entry, issue } => {
                serde_json::json!({"code":self.code(), "entry":entry, "message":issue})
            }
            _ => serde_json::json!({"code":self.code()}),
        };
        diagnostic["recoveryDirectory"] = serde_json::json!(self.recovery_directory());
        diagnostic
    }
    fn recovery_hint(&self) -> &'static str {
        match self {
            Self::Recovery { .. } => {
                "Recover the retained transaction reported above before retrying."
            }
            Self::Code("env.schema_missing") => "Add envSchema to lpm.json, then retry.",
            Self::Code("env.generate_stale") => {
                "Rerun the same command without --check to update the generated files."
            }
            Self::Ownership {
                issue: "extra entry",
                ..
            } => "Remove extra files from the output directory, then rerun the same command.",
            Self::Ownership {
                issue: "invalid ownership manifest" | "not a generated directory",
                ..
            }
            | Self::Code("env.generate_unowned_directory") => {
                "This is not a generated directory. Choose a nonexistent output path, or move the existing directory aside before retrying."
            }
            Self::Ownership { .. } => {
                "Restore modified files from version control, or move the generated directory aside before retrying."
            }
            Self::Code("env.generate_path") => {
                "Choose a relative output directory inside the project with portable names. Avoid reserved Windows names, trailing dots or spaces, and : < > \" | ? * or backslashes."
            }
            Self::Generate(lpm_env_codegen::GenerateError::AdapterPrefix) => {
                "Use the adapter's public prefix, or choose a different adapter."
            }
            Self::Generate(
                lpm_env_codegen::GenerateError::Pattern | lpm_env_codegen::GenerateError::Budget,
            ) => "Reduce the schema or pattern size, then retry.",
            _ => {
                "Resolve the reported schema, configuration, or filesystem error, then retry `lpm env generate`."
            }
        }
    }
    fn recovery_directory(&self) -> Option<&Path> {
        match self {
            Self::Recovery { directory } => Some(directory),
            _ => None,
        }
    }
}

fn read_root(project: &Path) -> Result<String, Error> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
    use std::io::Read as _;
    let root = cap_std::fs::Dir::open_ambient_dir(project, cap_std::ambient_authority())
        .map_err(|_| Error::Code("env.root_unreadable"))?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = root
        .open_with("lpm.json", &options)
        .map_err(|_| Error::Code("env.root_unreadable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| Error::Code("env.root_unreadable"))?;
    if !metadata.is_file() || metadata.len() > 16 * 1024 * 1024 {
        return Err(Error::Code("env.root_unreadable"));
    }
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt as _;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(Error::Code("env.root_unreadable"));
        }
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Code("env.root_unreadable"))?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(Error::Code("env.root_unreadable"));
    }
    String::from_utf8(bytes).map_err(|_| Error::Code("env.root_unreadable"))
}

fn generate(
    project: &Path,
    environment: Option<&str>,
    scope: &Scope,
    output: &Path,
    adapter: lpm_env_codegen::Adapter,
    check: bool,
) -> Result<(String, String), Error> {
    let (snapshot, root_digest, contract_meta, canonical, artifacts) = {
        let local_config = match read_root(project) {
            Ok(root) => Some(
                lpm_runner::lpm_json::parse_lpm_json_in_detailed(project, &root).map_err(
                    |error| match error {
                        lpm_runner::lpm_json::ConfigReadError::Configuration(message) => {
                            Error::Configuration(message)
                        }
                        lpm_runner::lpm_json::ConfigReadError::Schema { error, .. } => {
                            Error::Schema(error)
                        }
                        other @ (lpm_runner::lpm_json::ConfigReadError::UnknownKey { .. }
                        | lpm_runner::lpm_json::ConfigReadError::InvalidCacheEnv {
                            ..
                        }) => Error::Configuration(other.to_string()),
                    },
                )?,
            ),
            Err(Error::Code("env.root_unreadable"))
                if matches!(
                    std::fs::symlink_metadata(project.join("lpm.json")),
                    Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
                ) =>
            {
                None
            }
            Err(err) => return Err(err),
        };
        let config =
            lpm_runner::lpm_json::apply_workspace_env_contract(project, local_config, None)
                .map_err(Error::Configuration)?
                .ok_or(Error::Code("env.schema_missing"))?;
        let schema = config
            .env_schema
            .as_ref()
            .ok_or(Error::Code("env.schema_missing"))?;
        let snapshot = config.env_schema_resolution.clone();
        let root_digest = config.root_content_digest;
        let contract_meta = config.env_contract_origins.clone();
        if snapshot.is_none()
            && !contract_meta
                .as_ref()
                .is_some_and(|meta| !meta.contributing_packages.is_empty())
        {
            return Err(Error::Code("env.schema_missing"));
        }
        if let Some(service) = &scope.service
            && !config.services.is_empty()
            && !config.services.contains_key(service)
        {
            return Err(Error::Context(format!(
                "unknown service {service:?}; select a configured service"
            )));
        }
        let selected = lpm_runner::dotenv::resolve_project_environment(environment, Some(&config))
            .map_err(|error| Error::Context(error.to_string()))?;
        let artifacts = lpm_env_codegen::generate(
            schema,
            lpm_env_codegen::Options {
                adapter,
                context: lpm_env::EvalContext {
                    environment: &selected.canonical,
                    stage: scope.stage.unwrap_or_default(),
                    service: scope.service.as_deref(),
                },
            },
        )?;
        (
            snapshot,
            root_digest,
            contract_meta,
            selected.canonical,
            artifacts,
        )
    };
    let fresh = || {
        if let Some(snapshot) = &snapshot {
            let root = read_root(project).map_err(|_| Error::Code("env.source_changed"))?;
            if !snapshot.matches_root_content(root.as_bytes()) {
                return Err(Error::Code("env.source_changed"));
            }
            snapshot
                .verify_dependencies()
                .map_err(|_| Error::Code("env.source_changed"))?;
        } else if let Some(expected_digest) = root_digest {
            use sha2::Digest as _;
            let root = read_root(project).map_err(|_| Error::Code("env.source_changed"))?;
            let actual: [u8; 32] = sha2::Sha256::digest(root.as_bytes()).into();
            if actual != expected_digest {
                return Err(Error::Code("env.source_changed"));
            }
        } else if !matches!(
            std::fs::symlink_metadata(project.join("lpm.json")),
            Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
        ) {
            return Err(Error::Code("env.source_changed"));
        }
        if let Some(meta) = &contract_meta {
            meta.verify_dependency_schemas()
                .map_err(|_| Error::Code("env.source_changed"))?;
        }
        Ok(())
    };
    publication::write(project, output, &artifacts, check, fresh)?;
    Ok((artifacts.identity, canonical))
}
