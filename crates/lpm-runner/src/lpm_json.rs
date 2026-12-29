//! `lpm.json` configuration reader.
//!
//! `lpm.json` sits alongside `package.json` and provides LPM-specific config:
//! - `runtime` — pinned runtime versions (e.g., `{"node": ">=22.0.0"}`)
//! - `env` — env file mapping per script (e.g., `{"dev": ".env.development"}`)
//! - `tasks` — task configuration with caching, dependencies, outputs
//! - `remoteCache` — hosted cache settings for cache-enabled tasks
//!
//! This file is optional. Falls back to `package.json` fields when absent.

use lpm_common::{BoundedReadError, CONFIG_FILE_SIZE_CAP_BYTES, read_text_file_capped};
use lpm_env::{EnvSchema, EnvironmentsConfig};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const LPM_JSON_SCHEMA_URL: &str = "https://cli.lpm.dev/schemas/lpm.json";
pub const MAX_DEV_SERVICES: usize = 256;
pub const MAX_READY_TIMEOUT_SECS: u64 = 60 * 60;

/// Configuration from `lpm.json`.
#[derive(Debug, Clone, Default, schemars::JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct LpmJsonConfig {
    /// Optional JSON Schema URI used by editors.
    #[serde(default, rename = "$schema")]
    #[schemars(extend("format" = "uri"))]
    pub schema: Option<String>,

    /// Stable project identifier for encrypted environment storage.
    #[serde(default)]
    pub vault: Option<String>,

    /// Optional display name used by vault sync when package.json has no name.
    #[serde(default)]
    pub name: Option<String>,

    /// Env sync state that older CLIs kept here; `lpm env` moves it to `.lpm/env-sync.json`.
    #[serde(default, rename = "vaultSync")]
    pub vault_sync: Option<VaultSyncConfig>,

    /// Pinned runtime versions.
    /// e.g., `{"node": ">=22.0.0", "deno": ">=2.0.0"}`
    #[serde(default)]
    pub runtime: HashMap<String, String>,

    /// Env file mapping per script name.
    /// e.g., `{"dev": ".env.development", "staging": ".env.staging"}`
    #[serde(default)]
    pub env: HashMap<String, String>,

    /// Task configuration for caching, dependency ordering, and outputs.
    #[serde(default)]
    pub tasks: HashMap<String, TaskConfig>,

    /// Hosted task cache configuration.
    #[serde(default, rename = "remoteCache")]
    pub remote_cache: Option<RemoteCacheConfig>,

    /// Pinned managed tool versions.
    /// e.g., `{"oxlint": "1.98.0", "oxfmt": "0.83.0", "rolldown": "1.5.1", "tsgo": "7.1.2"}`
    #[serde(default)]
    pub tools: HashMap<String, String>,

    /// Type-check configuration for `lpm check`.
    /// e.g., `{"engine": "tsgo"}`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<CheckConfig>,

    /// Dev services for multi-process orchestration.
    /// e.g., `{"web": {"command": "next dev", "port": 3000}}`
    #[serde(default, deserialize_with = "deserialize_unique_services")]
    #[schemars(extend(
        "maxProperties" = 256,
        "propertyNames" = {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_-]{0,63}$"}
    ))]
    pub services: HashMap<String, ServiceConfig>,

    /// Dev reverse-proxy configuration for friendly local hostnames.
    #[serde(default)]
    pub proxy: Option<ProxyConfig>,

    /// Enable local HTTPS for `lpm dev`.
    /// When `true`, `lpm dev` auto-generates and trusts a local certificate.
    /// Overridden by `--no-https` CLI flag.
    #[serde(default)]
    pub https: Option<bool>,

    /// Tunnel configuration for `lpm dev --tunnel`.
    /// e.g., `{"domain": "acme-api.lpm.llc"}`
    #[serde(default)]
    pub tunnel: Option<TunnelConfig>,

    /// Publish configuration for multi-registry publishing.
    /// e.g., `{"registries": ["lpm", "npm"], "npm": {"name": "@scope/pkg"}}`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish: Option<PublishConfig>,

    /// Environment variable schema for validation.
    /// Defines required vars, formats, patterns, defaults, and secrets.
    /// e.g., `{"envSchema": {"vars": {"DATABASE_URL": {"required": true, "format": "url"}}}}`
    #[serde(default, rename = "envSchema")]
    pub env_schema_source: Option<lpm_env::EnvSchemaDefinition>,
    /// Validated effective rules. Authored imports remain in env_schema_source.
    #[serde(skip)]
    #[schemars(skip)]
    pub env_schema: Option<EnvSchema>,
    /// Package attribution metadata when `env_schema` is monotonically composed
    /// with internal workspace dependency contracts.
    #[serde(skip)]
    #[schemars(skip)]
    pub env_contract_origins: Option<WorkspaceEnvContractMeta>,
    #[serde(skip)]
    #[schemars(skip)]
    pub env_schema_resolution: Option<std::sync::Arc<lpm_env_source::SchemaSnapshot>>,
    #[serde(skip)]
    #[schemars(skip)]
    pub root_content_digest: Option<[u8; 32]>,
    #[serde(skip)]
    #[schemars(skip)]
    pub task_fields_set: HashMap<String, TaskConfigFieldsSet>,
    #[serde(skip)]
    #[schemars(skip)]
    pub remote_cache_fields_set: RemoteCacheFieldsSet,
    #[serde(skip)]
    #[schemars(skip)]
    pub inherited_from_workspace_root: Option<std::path::PathBuf>,
    #[serde(skip)]
    #[schemars(skip)]
    pub inherited_root_content_digest: Option<[u8; 32]>,

    /// Optional advisory broker conversion hints (`key -> { presetId, reason? }`).
    /// Strictly preset-ID-only: Vault loads hosts, placements, and trust roots
    /// exclusively from its built-in catalog.
    #[serde(
        default,
        rename = "brokerSuggestions",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub broker_suggestions: HashMap<String, BrokerSuggestion>,

    /// Versioned per-environment declarative Through LPM binding proposals
    /// (`{ version: 1, environments: { <env>: { <KEY>: ... } } }`).
    /// Parsed leniently at load time so unknown versions or per-key errors
    /// produce targeted diagnostics without breaking active approved bindings.
    #[serde(
        default,
        rename = "brokerRequests",
        skip_serializing_if = "Option::is_none"
    )]
    pub broker_requests: Option<serde_json::Value>,

    /// Named environment definitions with inheritance.
    /// e.g., `{"environments": {"staging": {"extends": "base", "file": ".env.staging"}}}`
    #[serde(default)]
    pub environments: Option<EnvironmentsConfig>,

    /// Local-HTTPS certificate configuration.
    ///
    /// `extra_permitted_dns` entries are validated at parse time and can be
    /// consumed by project-scoped certificate-chain generation.
    #[serde(default)]
    pub cert: Option<CertBlock>,
}

/// Freshness record for one reachable workspace dependency's `lpm.json` and
/// any `$extends` fragments it imported during contract composition.
#[derive(Debug, Clone)]
pub struct DependencySchemaFreshness {
    pub dir: PathBuf,
    pub lpm_json_digest: Option<[u8; 32]>,
    pub snapshot: Option<std::sync::Arc<lpm_env_source::SchemaSnapshot>>,
}

impl PartialEq for DependencySchemaFreshness {
    fn eq(&self, other: &Self) -> bool {
        self.dir == other.dir
            && self.lpm_json_digest == other.lpm_json_digest
            && self.snapshot.as_ref().map(|s| s.fingerprint)
                == other.snapshot.as_ref().map(|s| s.fingerprint)
    }
}

impl Eq for DependencySchemaFreshness {}

impl DependencySchemaFreshness {
    pub fn verify(&self) -> Result<(), String> {
        use sha2::{Digest as _, Sha256};
        let path = self.dir.join("lpm.json");
        match lpm_common::read_text_file_capped_nofollow(&path, CONFIG_FILE_SIZE_CAP_BYTES) {
            Ok(content) => {
                let actual: [u8; 32] = Sha256::digest(content.as_bytes()).into();
                if self.lpm_json_digest != Some(actual) {
                    return Err(format!("env.source_changed at {}", path.display()));
                }
                if let Some(snapshot) = &self.snapshot {
                    if !snapshot.matches_root_content(content.as_bytes()) {
                        return Err(format!("env.source_changed at {}", path.display()));
                    }
                    snapshot
                        .verify_dependencies()
                        .map_err(|error| error.to_string())?;
                }
                Ok(())
            }
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                if self.lpm_json_digest.is_some() || self.snapshot.is_some() {
                    return Err(format!("env.source_changed at {}", path.display()));
                }
                Ok(())
            }
            Err(_) => Err(format!("env.source_changed at {}", path.display())),
        }
    }
}

/// Attribution metadata when a package's effective `envSchema` incorporates
/// requirements from internal workspace dependencies (or tracks freshness of
/// reachable dependencies whose `lpm.json` or `package.json` could introduce
/// one).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceEnvContractMeta {
    pub var_origins: std::collections::BTreeMap<String, Vec<String>>,
    pub group_origins: std::collections::BTreeMap<String, Vec<String>>,
    pub contributing_packages: Vec<String>,
    pub dependency_schema_paths: Vec<String>,
    pub dependency_watch_dirs: Vec<PathBuf>,
    pub dependency_freshness: Vec<DependencySchemaFreshness>,
    pub manifest_digests: Vec<(PathBuf, Option<[u8; 32]>)>,
    pub composed_fingerprint: [u8; 32],
}

fn read_manifest_digest(path: &Path) -> Result<Option<[u8; 32]>, String> {
    use sha2::{Digest as _, Sha256};
    match lpm_common::read_text_file_capped_nofollow(path, CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(content) => Ok(Some(Sha256::digest(content.as_bytes()).into())),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => Ok(None),
        Err(_) => Err(format!("env.source_changed at {}", path.display())),
    }
}

impl WorkspaceEnvContractMeta {
    /// Verify that every reachable workspace dependency's `lpm.json`,
    /// imported schema fragments, and graph-defining `package.json` manifests
    /// still match what was composed.
    pub fn verify_dependency_schemas(&self) -> Result<(), String> {
        for (manifest_path, expected) in &self.manifest_digests {
            let actual = read_manifest_digest(manifest_path)?;
            if &actual != expected {
                return Err(format!("env.source_changed at {}", manifest_path.display()));
            }
        }
        for dep in &self.dependency_freshness {
            dep.verify()?;
        }
        Ok(())
    }
}

/// Typed error separating local `lpm.json` read/parse failures from workspace
/// `envSchema` contract composition failures so callers preserve stable error codes.
#[derive(Debug, Clone)]
pub enum LpmJsonContractError {
    Read(String),
    UnknownKey(Box<lpm_common::error::UnknownConfigKeyError>),
    InvalidCacheEnv(Box<lpm_common::error::InvalidCacheEnvError>),
    Contract(String),
}

impl std::fmt::Display for LpmJsonContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read(msg) | Self::Contract(msg) => f.write_str(msg),
            Self::UnknownKey(err) => match &err.did_you_mean {
                Some(suggestion) => write!(
                    f,
                    "unknown key `{}` at `{}` in {} (did you mean `{suggestion}`?)",
                    err.key, err.path, err.file
                ),
                None => write!(
                    f,
                    "unknown key `{}` at `{}` in {}",
                    err.key, err.path, err.file
                ),
            },
            Self::InvalidCacheEnv(err) => f.write_str(&err.message),
        }
    }
}

impl std::error::Error for LpmJsonContractError {}

impl LpmJsonContractError {
    pub fn into_lpm_error(self) -> lpm_common::LpmError {
        self.into_lpm_error_with_read_fallback(lpm_common::LpmError::Task)
    }

    pub fn into_lpm_error_with_read_fallback(
        self,
        fallback: impl FnOnce(String) -> lpm_common::LpmError,
    ) -> lpm_common::LpmError {
        match self {
            Self::Read(msg) => fallback(msg),
            Self::UnknownKey(err) => lpm_common::LpmError::UnknownConfigKey(err),
            Self::InvalidCacheEnv(err) => lpm_common::LpmError::InvalidCacheEnv(err),
            Self::Contract(msg) => lpm_common::LpmError::EnvValidation(msg),
        }
    }
}

/// Result of resolving `lpm env schema` with optional workspace dependency composition.
#[derive(Debug)]
pub struct EffectiveSchemaDefinition {
    pub schema: EnvSchema,
    pub local: Option<lpm_env_source::ResolvedSchema>,
    pub contract_origins: Option<WorkspaceEnvContractMeta>,
    pub fingerprint: [u8; 32],
}

/// Structured failure from `resolve_effective_schema_definition`.
#[derive(Debug, Clone)]
pub enum EffectiveSchemaError {
    Source(Box<lpm_env_source::SourceError>),
    ContractConflict(lpm_env::EnvContractConflict),
    DependencyRead { package: String, message: String },
}

impl std::fmt::Display for EffectiveSchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Source(err) => err.fmt(f),
            Self::ContractConflict(conflict) => conflict.fmt(f),
            Self::DependencyRead { package, message } => {
                write!(
                    f,
                    "failed to load envSchema for workspace dependency {package}: {message}"
                )
            }
        }
    }
}

impl std::error::Error for EffectiveSchemaError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum WorkspaceNodeId {
    Root,
    Member(usize),
}

fn canonical_schema_fingerprint(
    schema: &EnvSchema,
    contributing_packages: &[String],
    local_fingerprint: Option<[u8; 32]>,
) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    #[derive(Serialize)]
    struct CanonicalSchema<'a> {
        client_prefixes: &'a [String],
        groups: std::collections::BTreeMap<&'a String, &'a lpm_env::VarGroup>,
        #[serde(rename = "strictClosure", skip_serializing_if = "std::ops::Not::not")]
        strict_closure: bool,
        vars: std::collections::BTreeMap<&'a String, &'a lpm_env::EnvVarRule>,
    }

    let canonical = CanonicalSchema {
        client_prefixes: &schema.client_prefixes,
        groups: schema.groups.iter().collect(),
        strict_closure: schema.strict_closure,
        vars: schema.vars.iter().collect(),
    };
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-env-contract-v2\0");
    if let Some(fp) = local_fingerprint {
        hasher.update(fp);
    }
    for pkg in contributing_packages {
        hasher.update(pkg.as_bytes());
        hasher.update(b"\0");
    }
    let bytes = serde_json::to_vec(&canonical).expect("canonical EnvSchema must serialize");
    hasher.update(&bytes);
    hasher.finalize().into()
}

fn has_runtime_deps(pkg: &lpm_workspace::PackageJson) -> bool {
    if !pkg.dependencies.is_empty() || !pkg.optional_dependencies.is_empty() {
        return true;
    }
    pkg.peer_dependencies.keys().any(|key| {
        !pkg.peer_dependencies_meta
            .get(key)
            .is_some_and(|meta| meta.optional)
    })
}

fn package_has_runtime_deps(project_dir: &Path) -> Result<bool, String> {
    let pkg_path = project_dir.join("package.json");
    match lpm_workspace::read_package_json(&pkg_path) {
        Ok(pkg) => Ok(has_runtime_deps(&pkg)),
        Err(lpm_workspace::WorkspaceError::NotFound(_)) => Ok(false),
        Err(err) => Err(format!(
            "failed to read {} while composing workspace envSchema: {err}",
            pkg_path.display()
        )),
    }
}

#[derive(Clone)]
struct LoadedDepSchema {
    schema: std::sync::Arc<EnvSchema>,
    snapshot: std::sync::Arc<lpm_env_source::SchemaSnapshot>,
    lpm_json_digest: [u8; 32],
    fragment_paths: Vec<String>,
}

#[derive(Clone)]
struct DepSchemaReadError {
    message: String,
    requested_paths: Vec<String>,
}

fn read_dependency_env_schema(
    dir: &Path,
) -> Result<(Option<LoadedDepSchema>, Option<[u8; 32]>), DepSchemaReadError> {
    use sha2::{Digest as _, Sha256};

    #[derive(Deserialize)]
    struct Projection {
        #[serde(rename = "envSchema")]
        schema: Option<lpm_env::EnvSchemaDefinition>,
    }

    let lpm_json_path = dir.join("lpm.json");
    let content = match lpm_common::read_text_file_capped_nofollow(
        &lpm_json_path,
        CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok((None, None)),
        Err(err) => {
            return Err(DepSchemaReadError {
                message: format!(
                    "failed to read {} while composing workspace envSchema: {err}",
                    lpm_json_path.display()
                ),
                requested_paths: Vec::new(),
            });
        }
    };

    let digest: [u8; 32] = Sha256::digest(content.as_bytes()).into();
    let projection: Projection = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
        .map_err(|_| DepSchemaReadError {
            message: unknown_env_schema_field_in(&content).map_or_else(
                || {
                    lpm_env_source::SourceError::new(
                        "env.invalid_definition",
                        "parse",
                        "lpm.json",
                        "/envSchema",
                    )
                    .to_string()
                },
                |unknown| lpm_env_source::unknown_field_error("lpm.json", &unknown).to_string(),
            ),
            requested_paths: Vec::new(),
        })?;
    let Some(definition) = projection.schema else {
        return Ok((None, Some(digest)));
    };
    let canon_dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let resolved =
        lpm_env_source::resolve_schema(dir, content.as_bytes(), definition).map_err(|err| {
            let requested_paths = err
                .requested_paths
                .iter()
                .map(|path| canon_dir.join(path).to_string_lossy().into_owned())
                .collect();
            DepSchemaReadError {
                message: err.to_string(),
                requested_paths,
            }
        })?;
    resolved
        .verify_dependencies()
        .map_err(|err| DepSchemaReadError {
            message: err.to_string(),
            requested_paths: resolved
                .dependencies
                .iter()
                .map(|dep| canon_dir.join(&dep.path).to_string_lossy().into_owned())
                .collect(),
        })?;
    let fragment_paths = resolved
        .dependencies
        .iter()
        .map(|dep| canon_dir.join(&dep.path).to_string_lossy().into_owned())
        .collect();
    Ok((
        Some(LoadedDepSchema {
            schema: std::sync::Arc::new(resolved.schema),
            snapshot: resolved.snapshot,
            lpm_json_digest: digest,
            fragment_paths,
        }),
        Some(digest),
    ))
}

type CachedDepSchema = Result<(Option<LoadedDepSchema>, Option<[u8; 32]>), DepSchemaReadError>;

struct EvaluatedDep<K> {
    key: K,
    dep_canon: Option<PathBuf>,
    loaded: Option<LoadedDepSchema>,
    lpm_json_digest: Option<[u8; 32]>,
}

struct ComposedContractOutput {
    composed: Option<lpm_env::ComposedEnvContract>,
    dependency_schema_paths: Vec<String>,
    dependency_watch_dirs: Vec<PathBuf>,
    dependency_freshness: Vec<DependencySchemaFreshness>,
    manifest_digests: Vec<(PathBuf, Option<[u8; 32]>)>,
}

/// Reusable workspace-scoped resolver for transitive `envSchema` contract
/// composition. Pre-indexes member names/paths once without eager `canonicalize`
/// syscalls and memoizes each dependency's parsed `envSchema` via `Arc`.
pub struct WorkspaceEnvContractResolver<'a> {
    workspace: &'a lpm_workspace::Workspace,
    unreadable_members: &'a std::collections::BTreeMap<PathBuf, String>,
    unreadable_member_names: &'a std::collections::BTreeMap<String, Vec<PathBuf>>,
    root_canon: std::cell::OnceCell<PathBuf>,
    home_canon: std::cell::OnceCell<Option<PathBuf>>,
    node_by_name: HashMap<&'a str, Vec<WorkspaceNodeId>>,
    node_by_path: HashMap<&'a Path, WorkspaceNodeId>,
    node_by_canon_path: std::cell::OnceCell<HashMap<PathBuf, WorkspaceNodeId>>,
    unreadable_by_canon_path: std::cell::OnceCell<HashMap<PathBuf, &'a str>>,
    schema_cache: std::cell::RefCell<HashMap<WorkspaceNodeId, CachedDepSchema>>,
}

static EMPTY_UNREADABLE_MEMBERS: std::sync::OnceLock<std::collections::BTreeMap<PathBuf, String>> =
    std::sync::OnceLock::new();
static EMPTY_UNREADABLE_NAMES: std::sync::OnceLock<
    std::collections::BTreeMap<String, Vec<PathBuf>>,
> = std::sync::OnceLock::new();

impl<'a> WorkspaceEnvContractResolver<'a> {
    pub fn new(workspace: &'a lpm_workspace::Workspace) -> Self {
        let empty = EMPTY_UNREADABLE_MEMBERS.get_or_init(std::collections::BTreeMap::new);
        let empty_names = EMPTY_UNREADABLE_NAMES.get_or_init(std::collections::BTreeMap::new);
        Self::with_unreadable_members(workspace, empty, empty_names)
    }

    pub fn from_discovered(discovered: &'a lpm_workspace::EnvContractWorkspace) -> Self {
        Self::with_unreadable_members(
            &discovered.workspace,
            &discovered.unreadable_members,
            &discovered.unreadable_member_names,
        )
    }

    pub fn with_unreadable_members(
        workspace: &'a lpm_workspace::Workspace,
        unreadable_members: &'a std::collections::BTreeMap<PathBuf, String>,
        unreadable_member_names: &'a std::collections::BTreeMap<String, Vec<PathBuf>>,
    ) -> Self {
        let mut node_by_name: HashMap<&'a str, Vec<WorkspaceNodeId>> =
            HashMap::with_capacity(workspace.members.len() + 1);
        let mut node_by_path: HashMap<&'a Path, WorkspaceNodeId> =
            HashMap::with_capacity(workspace.members.len() + 1);

        let mut register_name = |name: &'a str, node: WorkspaceNodeId| {
            if name.is_empty() {
                return;
            }
            let entry = node_by_name.entry(name).or_default();
            if !entry.contains(&node) {
                entry.push(node);
            }
        };

        for (idx, member) in workspace.members.iter().enumerate() {
            let node = WorkspaceNodeId::Member(idx);
            node_by_path.insert(member.path.as_path(), node);
            if let Some(name) = member.package.name.as_deref() {
                register_name(name, node);
            }
        }
        let root_is_member = node_by_path.contains_key(workspace.root.as_path());
        if !root_is_member {
            node_by_path.insert(workspace.root.as_path(), WorkspaceNodeId::Root);
            if let Some(name) = workspace.root_package.name.as_deref() {
                register_name(name, WorkspaceNodeId::Root);
            }
        }

        Self {
            workspace,
            unreadable_members,
            unreadable_member_names,
            root_canon: std::cell::OnceCell::new(),
            home_canon: std::cell::OnceCell::new(),
            node_by_name,
            node_by_path,
            node_by_canon_path: std::cell::OnceCell::new(),
            unreadable_by_canon_path: std::cell::OnceCell::new(),
            schema_cache: std::cell::RefCell::new(HashMap::new()),
        }
    }

    fn root_canon(&self) -> &Path {
        self.root_canon
            .get_or_init(|| {
                self.workspace
                    .root
                    .canonicalize()
                    .unwrap_or_else(|_| self.workspace.root.clone())
            })
            .as_path()
    }

    fn home_canon(&self) -> Option<&Path> {
        self.home_canon
            .get_or_init(|| lpm_common::npm_home_dir().map(|h| h.canonicalize().unwrap_or(h)))
            .as_deref()
    }

    fn canon_path_index(&self) -> &HashMap<PathBuf, WorkspaceNodeId> {
        self.node_by_canon_path.get_or_init(|| {
            let mut map = HashMap::with_capacity(self.workspace.members.len() + 1);
            for (idx, member) in self.workspace.members.iter().enumerate() {
                let canon = member
                    .path
                    .canonicalize()
                    .unwrap_or_else(|_| member.path.clone());
                map.insert(canon, WorkspaceNodeId::Member(idx));
            }
            let root_canon = self.root_canon().to_path_buf();
            map.entry(root_canon).or_insert(WorkspaceNodeId::Root);
            map
        })
    }

    fn unreadable_canon_index(&self) -> &HashMap<PathBuf, &'a str> {
        self.unreadable_by_canon_path.get_or_init(|| {
            self.unreadable_members
                .iter()
                .map(|(path, msg)| {
                    let canon = path.canonicalize().unwrap_or_else(|_| path.clone());
                    (canon, msg.as_str())
                })
                .collect()
        })
    }

    fn crosses_home_boundary(&self, project_canon: &Path) -> bool {
        let root_canon = self.root_canon();
        if project_canon == root_canon {
            return false;
        }
        let Some(home_canon) = self.home_canon() else {
            return false;
        };
        project_canon.starts_with(home_canon) && home_canon.starts_with(root_canon)
    }

    fn node_package(&self, node: WorkspaceNodeId) -> &'a lpm_workspace::PackageJson {
        match node {
            WorkspaceNodeId::Root => &self.workspace.root_package,
            WorkspaceNodeId::Member(idx) => &self.workspace.members[idx].package,
        }
    }

    fn node_path(&self, node: WorkspaceNodeId) -> &'a Path {
        match node {
            WorkspaceNodeId::Root => &self.workspace.root,
            WorkspaceNodeId::Member(idx) => &self.workspace.members[idx].path,
        }
    }

    fn node_name_and_rel(&self, node: WorkspaceNodeId) -> (String, String) {
        match node {
            WorkspaceNodeId::Root => {
                let name = self
                    .workspace
                    .root_package
                    .name
                    .clone()
                    .unwrap_or_else(|| ".".to_string());
                (name, ".".to_string())
            }
            WorkspaceNodeId::Member(idx) => {
                let member = &self.workspace.members[idx];
                let rel = member
                    .path
                    .strip_prefix(&self.workspace.root)
                    .unwrap_or(&member.path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let name = member.package.name.clone().unwrap_or_else(|| rel.clone());
                (name, rel)
            }
        }
    }

    fn resolve_dep_edge(
        &self,
        declarer_dir: &Path,
        dep_key: &str,
        spec: &str,
    ) -> Result<Option<WorkspaceNodeId>, String> {
        let mut trimmed = spec.trim();
        if trimmed.starts_with("catalog:") {
            let resolved = lpm_workspace::resolve_catalog_reference(
                dep_key,
                trimmed,
                &self.workspace.root_package.catalogs,
            )
            .map_err(|err| format!("failed to resolve catalog dependency '{dep_key}': {err}"))?;
            let Some(resolved_spec) = resolved else {
                return Ok(None);
            };
            trimmed = resolved_spec.trim();
        }

        // Explicit relative-path specifiers: `workspace:./...`, `file:...`, `link:...`
        let rel_path = lpm_workspace::workspace_relative_path(trimmed)
            .or_else(|| trimmed.strip_prefix("file:"))
            .or_else(|| trimmed.strip_prefix("link:"));
        if let Some(rel) = rel_path {
            let candidate = declarer_dir.join(rel);
            let Ok(canon) = candidate.canonicalize() else {
                return Ok(None);
            };
            if let Some(err) = self.unreadable_canon_index().get(&canon) {
                return Err(format!(
                    "failed to read workspace dependency '{dep_key}' at {}: {err}",
                    candidate.display()
                ));
            }
            return Ok(self.canon_path_index().get(&canon).copied());
        }

        if let Some(ws_rest) = trimmed.strip_prefix("workspace:") {
            // Handle aliased `workspace:@scope/pkg@*` / `workspace:pkg@*`
            let (target_name, version_part) = if let Some(after_at) = ws_rest.strip_prefix('@') {
                if let Some(slash) = after_at.find('/') {
                    let tail = &after_at[slash + 1..];
                    if let Some(ver_at) = tail.find('@') {
                        let name_end = 1 + slash + 1 + ver_at;
                        (&ws_rest[..name_end], &ws_rest[name_end + 1..])
                    } else {
                        (dep_key, ws_rest)
                    }
                } else {
                    (dep_key, ws_rest)
                }
            } else if let Some((pkg, ver)) = ws_rest.split_once('@')
                && !pkg.is_empty()
            {
                (pkg, ver)
            } else {
                (dep_key, ws_rest)
            };

            let node = match self.node_by_name.get(target_name).map(Vec::as_slice) {
                Some([single]) => *single,
                Some(many) if many.len() > 1 => {
                    return Err(format!(
                        "ambiguous workspace dependency '{target_name}' matches multiple workspace members"
                    ));
                }
                _ => {
                    if let Some((path, err)) = self.unreadable_members.iter().next() {
                        return Err(format!(
                            "cannot resolve workspace dependency '{target_name}' while {} is unreadable: {err}",
                            path.display()
                        ));
                    }
                    return Err(format!(
                        "workspace dependency '{dep_key}' ({trimmed}) does not match any workspace member"
                    ));
                }
            };
            if matches!(version_part, "" | "*" | "^" | "~") {
                return Ok(Some(node));
            }
            let member_ver = self
                .node_package(node)
                .version
                .as_deref()
                .unwrap_or("0.0.0");
            let canonical_spec = format!("workspace:{version_part}");
            lpm_workspace::validate_workspace_protocol_version(
                target_name,
                &canonical_spec,
                member_ver,
            )?;
            return Ok(Some(node));
        }

        if trimmed.starts_with("npm:")
            || trimmed.starts_with("portal:")
            || trimmed.starts_with("patch:")
            || trimmed.starts_with("git+")
            || trimmed.starts_with("git:")
            || trimmed.starts_with("http:")
            || trimmed.starts_with("https:")
            || trimmed.starts_with("github:")
        {
            return Ok(None);
        }

        // Plain version range: match local workspace members using the same
        // semver/wildcard/0.0.0-default semantics as the workspace installer.
        if let Some(nodes) = self.node_by_name.get(dep_key) {
            let matching: Vec<WorkspaceNodeId> = nodes
                .iter()
                .copied()
                .filter(|&node| {
                    let member_ver = self
                        .node_package(node)
                        .version
                        .as_deref()
                        .unwrap_or("0.0.0");
                    lpm_workspace::version_satisfies_range(member_ver, trimmed)
                })
                .collect();
            return match matching.as_slice() {
                [] => Ok(None),
                [single] => Ok(Some(*single)),
                _ => Err(format!(
                    "ambiguous workspace dependency '{dep_key}' matches multiple workspace members"
                )),
            };
        }
        if !self.unreadable_members.is_empty() {
            if let Some(paths) = self.unreadable_member_names.get(dep_key)
                && let Some(first_path) = paths.first()
                && let Some(err) = self.unreadable_members.get(first_path)
            {
                return Err(format!(
                    "cannot resolve workspace dependency '{dep_key}' while {} is unreadable: {err}",
                    first_path.display()
                ));
            }
            for nm_base in [declarer_dir, self.workspace.root.as_path()] {
                let candidate = nm_base.join("node_modules").join(dep_key);
                if let Ok(canon) = candidate.canonicalize()
                    && let Some(err) = self.unreadable_canon_index().get(&canon)
                {
                    return Err(format!(
                        "cannot resolve workspace dependency '{dep_key}' while {} is unreadable: {err}",
                        canon.display()
                    ));
                }
            }
        }
        Ok(None)
    }

    fn locate_self_node(&self, project_dir: &Path) -> Option<WorkspaceNodeId> {
        if let Some(&node) = self.node_by_path.get(project_dir) {
            return Some(node);
        }
        let project_canon = project_dir
            .canonicalize()
            .unwrap_or_else(|_| project_dir.to_path_buf());
        self.canon_path_index().get(&project_canon).copied()
    }

    fn collect_transitive_deps(
        &self,
        project_dir: &Path,
    ) -> Result<Option<(String, String, Vec<WorkspaceNodeId>)>, EffectiveSchemaError> {
        let Some(self_node) = self.locate_self_node(project_dir) else {
            return Ok(None);
        };
        let project_canon = project_dir
            .canonicalize()
            .unwrap_or_else(|_| project_dir.to_path_buf());
        if self.crosses_home_boundary(&project_canon) {
            return Ok(None);
        }

        let (consumer_name, consumer_rel_path) = self.node_name_and_rel(self_node);

        let mut visited: std::collections::HashSet<WorkspaceNodeId> =
            std::collections::HashSet::new();
        let mut queue: std::collections::VecDeque<WorkspaceNodeId> =
            std::collections::VecDeque::new();

        let enqueue_runtime_deps = |from_node: WorkspaceNodeId,
                                    visited: &mut std::collections::HashSet<WorkspaceNodeId>,
                                    queue: &mut std::collections::VecDeque<WorkspaceNodeId>|
         -> Result<(), EffectiveSchemaError> {
            let pkg = self.node_package(from_node);
            let dir = self.node_path(from_node);
            // Traverse runtime dependency edges (`dependencies`,
            // `optionalDependencies`, and required `peerDependencies`);
            // `devDependencies` and optional `peerDependencies` are excluded.
            let mut edges: Vec<(&str, &str)> = pkg
                .dependencies
                .iter()
                .chain(pkg.optional_dependencies.iter())
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            for (k, v) in &pkg.peer_dependencies {
                let is_optional_peer = pkg
                    .peer_dependencies_meta
                    .get(k)
                    .is_some_and(|meta| meta.optional);
                if !is_optional_peer {
                    edges.push((k.as_str(), v.as_str()));
                }
            }
            edges.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
            for (dep_key, spec) in edges {
                let target = self
                    .resolve_dep_edge(dir, dep_key, spec)
                    .map_err(|message| EffectiveSchemaError::DependencyRead {
                        package: dep_key.to_string(),
                        message,
                    })?;
                if let Some(target) = target
                    && target != self_node
                    && visited.insert(target)
                {
                    queue.push_back(target);
                }
            }
            Ok(())
        };

        enqueue_runtime_deps(self_node, &mut visited, &mut queue)?;
        while let Some(current) = queue.pop_front() {
            enqueue_runtime_deps(current, &mut visited, &mut queue)?;
        }

        let mut dep_nodes: Vec<WorkspaceNodeId> = visited.into_iter().collect();
        dep_nodes.sort_by(|&a, &b| {
            self.node_package(a)
                .name
                .cmp(&self.node_package(b).name)
                .then_with(|| self.node_path(a).cmp(self.node_path(b)))
        });
        Ok(Some((consumer_name, consumer_rel_path, dep_nodes)))
    }

    fn cached_dep_schema_raw(&self, node: WorkspaceNodeId) -> CachedDepSchema {
        if let Some(cached) = self.schema_cache.borrow().get(&node) {
            return cached.clone();
        }
        let dep_path = self.node_path(node);
        let result = match dep_path.canonicalize() {
            Err(err) => Err(DepSchemaReadError {
                message: format!("failed to canonicalize {}: {err}", dep_path.display()),
                requested_paths: Vec::new(),
            }),
            Ok(dep_canon) => self.read_dep_schema_for_canon(dep_path, &dep_canon),
        };
        self.schema_cache.borrow_mut().insert(node, result.clone());
        result
    }

    fn read_dep_schema_for_canon(&self, dep_path: &Path, dep_canon: &Path) -> CachedDepSchema {
        if !dep_canon.starts_with(self.root_canon()) {
            return Err(DepSchemaReadError {
                message: format!(
                    "refusing workspace dependency outside workspace root: {}",
                    dep_path.display()
                ),
                requested_paths: Vec::new(),
            });
        }
        read_dependency_env_schema(dep_canon)
    }

    fn cached_dep_schema_with_canon(
        &self,
        node: WorkspaceNodeId,
        dep_canon: &Path,
    ) -> Result<(Option<LoadedDepSchema>, Option<[u8; 32]>), EffectiveSchemaError> {
        let cached = if let Some(hit) = self.schema_cache.borrow().get(&node) {
            hit.clone()
        } else {
            let result = self.read_dep_schema_for_canon(self.node_path(node), dep_canon);
            self.schema_cache.borrow_mut().insert(node, result.clone());
            result
        };
        cached.map_err(|err| {
            let (name, _) = self.node_name_and_rel(node);
            EffectiveSchemaError::DependencyRead {
                package: name,
                message: err.message,
            }
        })
    }

    fn compose(
        &self,
        project_dir: &Path,
        local_schema: Option<&EnvSchema>,
    ) -> Result<Option<ComposedContractOutput>, EffectiveSchemaError> {
        self.compose_inner(project_dir, local_schema, true)
    }

    fn compose_inner(
        &self,
        project_dir: &Path,
        local_schema: Option<&EnvSchema>,
        include_watch_meta: bool,
    ) -> Result<Option<ComposedContractOutput>, EffectiveSchemaError> {
        let Some((consumer_name, consumer_rel_path, dep_nodes)) =
            self.collect_transitive_deps(project_dir)?
        else {
            return Ok(None);
        };
        if dep_nodes.is_empty() {
            return Ok(None);
        }

        let open_root = (!include_watch_meta)
            .then(|| {
                cap_std::fs::Dir::open_ambient_dir(self.root_canon(), cap_std::ambient_authority())
                    .ok()
            })
            .flatten();
        let mut parent_dir_cache = CapParentDirCache::default();

        let mut dep_loaded: Vec<(String, String, std::sync::Arc<EnvSchema>)> = Vec::new();
        let mut evaluated_deps: Vec<EvaluatedDep<WorkspaceNodeId>> =
            Vec::with_capacity(dep_nodes.len());

        for node in dep_nodes {
            let dep_dir = self.node_path(node);
            if !include_watch_meta
                && let Some(root_dir) = open_root.as_ref()
                && !self.schema_cache.borrow().contains_key(&node)
                && let Ok(rel) = dep_dir
                    .strip_prefix(&self.workspace.root)
                    .or_else(|_| dep_dir.strip_prefix(self.root_canon()))
                && let Ok(opened_dep) = parent_dir_cache.open_dir_cached(root_dir, rel)
                && matches!(
                    opened_dep.symlink_metadata("lpm.json"),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                )
            {
                self.schema_cache
                    .borrow_mut()
                    .insert(node, Ok((None, None)));
                evaluated_deps.push(EvaluatedDep {
                    key: node,
                    dep_canon: None,
                    loaded: None,
                    lpm_json_digest: None,
                });
                continue;
            }
            let dep_canon = dep_dir.canonicalize().map_err(|err| {
                let (name, _) = self.node_name_and_rel(node);
                EffectiveSchemaError::DependencyRead {
                    package: name,
                    message: format!("failed to canonicalize {}: {err}", dep_dir.display()),
                }
            })?;
            let (loaded, lpm_json_digest) = self.cached_dep_schema_with_canon(node, &dep_canon)?;
            if let Some(loaded_ref) = loaded.as_ref()
                && (!loaded_ref.schema.is_empty()
                    || !loaded_ref.schema.groups.is_empty()
                    || loaded_ref.schema.strict_closure)
            {
                let (name, rel) = self.node_name_and_rel(node);
                dep_loaded.push((name, rel, std::sync::Arc::clone(&loaded_ref.schema)));
            }
            evaluated_deps.push(EvaluatedDep {
                key: node,
                dep_canon: Some(dep_canon),
                loaded,
                lpm_json_digest,
            });
        }

        if dep_loaded.is_empty() && !include_watch_meta {
            return Ok(Some(ComposedContractOutput {
                composed: None,
                dependency_schema_paths: Vec::new(),
                dependency_watch_dirs: Vec::new(),
                dependency_freshness: Vec::new(),
                manifest_digests: Vec::new(),
            }));
        }

        let mut dep_paths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut dep_watch_dirs: std::collections::BTreeSet<PathBuf> =
            std::collections::BTreeSet::new();
        let mut dep_freshness: Vec<DependencySchemaFreshness> =
            Vec::with_capacity(evaluated_deps.len());
        let mut manifest_paths: std::collections::BTreeSet<PathBuf> =
            std::collections::BTreeSet::new();
        let project_canon = project_dir
            .canonicalize()
            .unwrap_or_else(|_| project_dir.to_path_buf());
        manifest_paths.insert(project_canon.join("package.json"));
        manifest_paths.insert(self.root_canon().join("package.json"));

        for EvaluatedDep {
            key: node,
            dep_canon: dep_canon_opt,
            loaded,
            lpm_json_digest,
        } in evaluated_deps
        {
            let dep_canon = match dep_canon_opt {
                Some(canon) => canon,
                None => {
                    let dep_dir = self.node_path(node);
                    dep_dir.canonicalize().map_err(|err| {
                        let (name, _) = self.node_name_and_rel(node);
                        EffectiveSchemaError::DependencyRead {
                            package: name,
                            message: format!("failed to canonicalize {}: {err}", dep_dir.display()),
                        }
                    })?
                }
            };
            dep_watch_dirs.insert(dep_canon.clone());
            dep_paths.insert(dep_canon.join("lpm.json").to_string_lossy().into_owned());
            let dep_pkg_json = dep_canon.join("package.json");
            dep_paths.insert(dep_pkg_json.to_string_lossy().into_owned());
            manifest_paths.insert(dep_pkg_json);
            if let Some(loaded) = loaded {
                for fragment in &loaded.fragment_paths {
                    if let Some(parent) = Path::new(fragment).parent() {
                        dep_watch_dirs.insert(parent.to_path_buf());
                    }
                }
                dep_paths.extend(loaded.fragment_paths.iter().cloned());
                dep_freshness.push(DependencySchemaFreshness {
                    dir: dep_canon,
                    lpm_json_digest: Some(loaded.lpm_json_digest),
                    snapshot: Some(loaded.snapshot),
                });
            } else {
                dep_freshness.push(DependencySchemaFreshness {
                    dir: dep_canon,
                    lpm_json_digest,
                    snapshot: None,
                });
            }
        }

        let mut manifest_digests = Vec::with_capacity(manifest_paths.len());
        for manifest_path in manifest_paths {
            let digest = read_manifest_digest(&manifest_path).map_err(|message| {
                EffectiveSchemaError::DependencyRead {
                    package: "package.json".to_string(),
                    message,
                }
            })?;
            manifest_digests.push((manifest_path, digest));
        }

        if dep_loaded.is_empty() {
            return Ok(Some(ComposedContractOutput {
                composed: None,
                dependency_schema_paths: dep_paths.into_iter().collect(),
                dependency_watch_dirs: dep_watch_dirs.into_iter().collect(),
                dependency_freshness: dep_freshness,
                manifest_digests,
            }));
        }

        let mut contributors: Vec<lpm_env::EnvContractContributor<'_>> =
            Vec::with_capacity(dep_loaded.len() + usize::from(local_schema.is_some()));
        for (name, rel, schema) in &dep_loaded {
            contributors.push(lpm_env::EnvContractContributor {
                package_name: name,
                member_path: rel,
                is_consumer: false,
                schema: schema.as_ref(),
            });
        }
        if let Some(local) = local_schema {
            contributors.push(lpm_env::EnvContractContributor {
                package_name: &consumer_name,
                member_path: &consumer_rel_path,
                is_consumer: true,
                schema: local,
            });
        }

        let composed = lpm_env::compose_env_contracts(&contributors)
            .map_err(EffectiveSchemaError::ContractConflict)?;
        Ok(Some(ComposedContractOutput {
            composed: Some(composed),
            dependency_schema_paths: dep_paths.into_iter().collect(),
            dependency_watch_dirs: dep_watch_dirs.into_iter().collect(),
            dependency_freshness: dep_freshness,
            manifest_digests,
        }))
    }

    /// Compose any internal workspace dependency `envSchema` contracts onto
    /// `local` for `project_dir`, reusing this resolver's index and schema cache.
    pub fn apply(
        &self,
        project_dir: &Path,
        local: Option<LpmJsonConfig>,
    ) -> Result<Option<LpmJsonConfig>, String> {
        let local_schema = local.as_ref().and_then(|cfg| cfg.env_schema.as_ref());
        let local_fp = local
            .as_ref()
            .and_then(|cfg| cfg.env_schema_resolution.as_ref())
            .map(|res| res.fingerprint);
        let Some(output) = self
            .compose_inner(project_dir, local_schema, local.is_some())
            .map_err(|err| err.to_string())?
        else {
            return Ok(local);
        };

        let Some(composed) = output.composed else {
            let Some(mut effective) = local else {
                return Ok(None);
            };
            effective.env_contract_origins = Some(WorkspaceEnvContractMeta {
                var_origins: std::collections::BTreeMap::new(),
                group_origins: std::collections::BTreeMap::new(),
                contributing_packages: Vec::new(),
                dependency_schema_paths: output.dependency_schema_paths,
                dependency_watch_dirs: output.dependency_watch_dirs,
                dependency_freshness: output.dependency_freshness,
                manifest_digests: output.manifest_digests,
                composed_fingerprint: local_fp.unwrap_or([0u8; 32]),
            });
            return Ok(Some(effective));
        };

        let composed_fingerprint = canonical_schema_fingerprint(
            &composed.schema,
            &composed.contributing_packages,
            local_fp,
        );
        let mut effective = local.unwrap_or_default();
        effective.env_schema = Some(composed.schema);
        effective.env_contract_origins = Some(WorkspaceEnvContractMeta {
            var_origins: composed.var_origins,
            group_origins: composed.group_origins,
            contributing_packages: composed.contributing_packages,
            dependency_schema_paths: output.dependency_schema_paths,
            dependency_watch_dirs: output.dependency_watch_dirs,
            dependency_freshness: output.dependency_freshness,
            manifest_digests: output.manifest_digests,
            composed_fingerprint,
        });
        Ok(Some(effective))
    }

    /// Collect dependency watch paths and directories for `project_dir` even
    /// when a dependency schema is currently invalid, so `--watch` can recover
    /// once the user edits the broken dependency file.
    pub fn watch_targets_for_project(&self, project_dir: &Path) -> (Vec<String>, Vec<PathBuf>) {
        let Ok(Some((_, _, dep_nodes))) = self.collect_transitive_deps(project_dir) else {
            return (Vec::new(), Vec::new());
        };
        let mut paths = std::collections::BTreeSet::new();
        let mut dirs = std::collections::BTreeSet::new();
        for node in dep_nodes {
            let dep_dir = self.node_path(node);
            let dep_canon = dep_dir
                .canonicalize()
                .unwrap_or_else(|_| dep_dir.to_path_buf());
            dirs.insert(dep_canon.clone());
            paths.insert(dep_canon.join("lpm.json").to_string_lossy().into_owned());
            paths.insert(
                dep_canon
                    .join("package.json")
                    .to_string_lossy()
                    .into_owned(),
            );
            match self.cached_dep_schema_raw(node) {
                Ok((Some(loaded), _)) => {
                    for fragment in loaded.fragment_paths {
                        if let Some(parent) = Path::new(&fragment).parent() {
                            dirs.insert(parent.to_path_buf());
                        }
                        paths.insert(fragment);
                    }
                }
                Err(err) => {
                    for requested in err.requested_paths {
                        if let Some(parent) = Path::new(&requested).parent() {
                            dirs.insert(parent.to_path_buf());
                        }
                        paths.insert(requested);
                    }
                }
                Ok((None, _)) => {}
            }
        }
        (paths.into_iter().collect(), dirs.into_iter().collect())
    }
}

/// Discover dependency watch paths and directories for `project_dir` on a
/// best-effort basis so `--watch` still observes sibling contract fixes after
/// an error.
pub fn workspace_env_contract_watch_targets(project_dir: &Path) -> (Vec<String>, Vec<PathBuf>) {
    let Ok(true) = package_has_runtime_deps(project_dir) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(Some(discovered)) = lpm_workspace::discover_workspace_for_env_contracts(project_dir)
    else {
        return (Vec::new(), Vec::new());
    };
    WorkspaceEnvContractResolver::from_discovered(&discovered)
        .watch_targets_for_project(project_dir)
}

/// Verified snapshot of workspace member directories and package names
/// validated against on-disk manifest and parent-directory stamps.
#[derive(Debug, Clone)]
pub struct VerifiedWorkspaceMemberEntry {
    pub name: Option<String>,
    pub rel_path: String,
}

/// Complete, stamp-verified member table for a workspace root, allowing
/// `apply_workspace_env_contract` to traverse only reachable runtime
/// dependencies instead of reading every sibling manifest.
#[derive(Debug, Clone)]
pub struct VerifiedWorkspaceMemberIndex {
    pub root: PathBuf,
    pub entries: Vec<VerifiedWorkspaceMemberEntry>,
}

#[derive(Default)]
struct CapParentDirCache {
    entries: Vec<(PathBuf, cap_std::fs::Dir)>,
}

impl CapParentDirCache {
    fn open_dir_cached(
        &mut self,
        root_dir: &cap_std::fs::Dir,
        relative: &Path,
    ) -> std::io::Result<cap_std::fs::Dir> {
        if relative.as_os_str().is_empty() || relative == Path::new(".") {
            return root_dir.try_clone();
        }
        let parent_path = relative.parent().unwrap_or_else(|| Path::new(""));
        let Some(leaf) = relative.file_name() else {
            return root_dir.open_dir(relative);
        };
        if parent_path.as_os_str().is_empty() {
            return root_dir.open_dir(leaf);
        }
        let pos = self
            .entries
            .iter()
            .position(|(cached, _)| cached == parent_path);
        let parent_idx = if let Some(idx) = pos {
            self.entries[idx..].rotate_left(1);
            self.entries.len() - 1
        } else {
            let parent_dir = root_dir.open_dir(parent_path)?;
            if self.entries.len() >= 8 {
                self.entries.remove(0);
            }
            self.entries.push((parent_path.to_path_buf(), parent_dir));
            self.entries.len() - 1
        };
        self.entries[parent_idx].1.open_dir(leaf)
    }
}

static WORKSPACE_ENV_CONTRACT_CACHE_EPOCH: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
static CACHE_EPOCH_TEST_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Current process-wide invalidation epoch for scoped workspace `envSchema`
/// contract caches. Callers that verify a member index before seeding should
/// capture this epoch before starting verification and pass it to
/// [`seed_verified_workspace_member_index`].
pub fn current_workspace_env_contract_cache_epoch() -> u64 {
    WORKSPACE_ENV_CONTRACT_CACHE_EPOCH.load(std::sync::atomic::Ordering::Acquire)
}

struct WorkspaceEnvContractScopeCache {
    epoch: u64,
    discovered_by_start:
        HashMap<PathBuf, Option<std::sync::Arc<lpm_workspace::EnvContractWorkspace>>>,
    no_local_apply_by_project: HashMap<PathBuf, Result<Option<LpmJsonConfig>, String>>,
    read_typed_by_project: HashMap<PathBuf, Result<Option<LpmJsonConfig>, LpmJsonContractError>>,
    verified_member_index_by_root: HashMap<PathBuf, std::sync::Arc<VerifiedWorkspaceMemberIndex>>,
}

impl WorkspaceEnvContractScopeCache {
    fn new() -> Self {
        Self {
            epoch: current_workspace_env_contract_cache_epoch(),
            discovered_by_start: HashMap::new(),
            no_local_apply_by_project: HashMap::new(),
            read_typed_by_project: HashMap::new(),
            verified_member_index_by_root: HashMap::new(),
        }
    }

    fn clear(&mut self) {
        self.discovered_by_start.clear();
        self.no_local_apply_by_project.clear();
        self.read_typed_by_project.clear();
        self.verified_member_index_by_root.clear();
    }

    fn sync_epoch(&mut self) {
        let current = current_workspace_env_contract_cache_epoch();
        if self.epoch != current {
            self.clear();
            self.epoch = current;
        }
    }
}

thread_local! {
    static WORKSPACE_ENV_CONTRACT_CACHE: std::cell::RefCell<Option<WorkspaceEnvContractScopeCache>> =
        const { std::cell::RefCell::new(None) };
}

/// Enable a short-lived thread-local cache for workspace `envSchema` contract
/// discovery and composition across the pre-spawn preparation steps of a single
/// command. Nested scopes reuse the outer cache; child execution advances the
/// process-wide invalidation epoch via [`clear_workspace_env_contract_cache`]
/// so follow-up scripts on any thread observe disk edits made by earlier scripts.
pub fn with_workspace_env_contract_cache<R>(f: impl FnOnce() -> R) -> R {
    struct ScopeGuard {
        installed: bool,
    }
    impl Drop for ScopeGuard {
        fn drop(&mut self) {
            if self.installed {
                WORKSPACE_ENV_CONTRACT_CACHE.with(|cell| {
                    *cell.borrow_mut() = None;
                });
            }
        }
    }

    let installed = WORKSPACE_ENV_CONTRACT_CACHE.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = Some(WorkspaceEnvContractScopeCache::new());
            true
        } else {
            false
        }
    });
    let _guard = ScopeGuard { installed };
    f()
}

/// Seed a stamp-verified workspace member index into the active scoped cache
/// so `apply_workspace_env_contract` can resolve reachable runtime dependencies
/// without re-statting or re-reading every workspace member manifest.
///
/// Discards the index if the process-wide invalidation epoch advanced since
/// `verified_at_epoch` was captured before stamp verification began.
pub fn seed_verified_workspace_member_index(
    index: VerifiedWorkspaceMemberIndex,
    verified_at_epoch: u64,
) {
    let has_root_target = index.entries.iter().any(|entry| entry.rel_path == ".");
    let paths_safe = index
        .entries
        .iter()
        .all(|entry| entry.rel_path == "." || is_safe_relative_subpath_str(&entry.rel_path));
    if !has_root_target || !paths_safe {
        return;
    }
    WORKSPACE_ENV_CONTRACT_CACHE.with(|cell| {
        if let Some(cache) = cell.borrow_mut().as_mut() {
            cache.sync_epoch();
            if cache.epoch == verified_at_epoch {
                let key = index
                    .root
                    .canonicalize()
                    .unwrap_or_else(|_| index.root.clone());
                cache
                    .verified_member_index_by_root
                    .insert(key, std::sync::Arc::new(index));
            }
        }
    });
}

/// Invalidate any active scoped workspace `envSchema` contract caches across
/// all threads (for example after a child process exits and may have modified
/// manifests).
pub fn clear_workspace_env_contract_cache() {
    #[cfg(test)]
    let _test_guard = CACHE_EPOCH_TEST_LOCK
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let next = WORKSPACE_ENV_CONTRACT_CACHE_EPOCH
        .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
        .wrapping_add(1);
    WORKSPACE_ENV_CONTRACT_CACHE.with(|cell| {
        if let Some(cache) = cell.borrow_mut().as_mut() {
            cache.clear();
            cache.epoch = next;
        }
    });
}

/// Schema version shared between `.lpm/workspace-sync-noop.json` writers and
/// the read-only verified member index loader.
pub const WORKSPACE_SYNC_NOOP_SCHEMA: u32 = 11;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
struct SyncNoopFileStampProjection {
    size: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    ctime_sec: i64,
    ctime_nsec: u32,
}

#[derive(Deserialize)]
struct SyncNoopDirStampProjection {
    rel_path: String,
    mtime_sec: i64,
    mtime_nsec: u32,
    ctime_sec: i64,
    ctime_nsec: u32,
}

#[derive(Deserialize)]
struct SyncNoopTargetProjection {
    name: String,
    rel_path: String,
    pkg_stamp: SyncNoopFileStampProjection,
    #[serde(default)]
    manifest_name_absent: bool,
}

#[derive(Deserialize)]
struct SyncNoopStateProjection {
    schema: u32,
    pnpm_workspace_yaml: Option<SyncNoopFileStampProjection>,
    yarnrc_yml: Option<SyncNoopFileStampProjection>,
    glob_parent_dirs: Vec<SyncNoopDirStampProjection>,
    #[serde(default)]
    absent_scan_roots: Vec<String>,
    targets: Vec<SyncNoopTargetProjection>,
}

#[cfg(windows)]
fn std_metadata_is_link_or_reparse(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(not(windows))]
fn std_metadata_is_link_or_reparse(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(windows)]
fn cap_metadata_is_link_or_reparse(meta: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt as _;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(not(windows))]
fn cap_metadata_is_link_or_reparse(meta: &cap_std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn metadata_timestamps_for_stamp(meta: &std::fs::Metadata) -> Option<(i64, u32, i64, u32)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Some((
            meta.mtime(),
            u32::try_from(meta.mtime_nsec()).ok()?,
            meta.ctime(),
            u32::try_from(meta.ctime_nsec()).ok()?,
        ))
    }
    #[cfg(not(unix))]
    {
        let modified = meta.modified().ok()?;
        let dur = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some((i64::try_from(dur.as_secs()).ok()?, dur.subsec_nanos(), 0, 0))
    }
}

fn file_stamp_matches(path: &Path, expected: SyncNoopFileStampProjection) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || std_metadata_is_link_or_reparse(&meta) {
        return false;
    }
    let Some((mtime_sec, mtime_nsec, ctime_sec, ctime_nsec)) = metadata_timestamps_for_stamp(&meta)
    else {
        return false;
    };
    SyncNoopFileStampProjection {
        size: meta.len(),
        mtime_sec,
        mtime_nsec,
        ctime_sec,
        ctime_nsec,
    } == expected
}

fn optional_file_stamp_matches(path: &Path, expected: Option<SyncNoopFileStampProjection>) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && !std_metadata_is_link_or_reparse(&meta) => {
            let Some(expected) = expected else {
                return false;
            };
            let Some((mtime_sec, mtime_nsec, ctime_sec, ctime_nsec)) =
                metadata_timestamps_for_stamp(&meta)
            else {
                return false;
            };
            SyncNoopFileStampProjection {
                size: meta.len(),
                mtime_sec,
                mtime_nsec,
                ctime_sec,
                ctime_nsec,
            } == expected
        }
        Ok(_) => false,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => expected.is_none(),
        Err(_) => false,
    }
}

/// Return `true` when `rel` is a non-empty relative path containing only normal
/// path components (no `.`, `..`, root dir, or Windows prefix).
pub fn is_safe_relative_subpath_str(rel: &str) -> bool {
    !rel.is_empty()
        && Path::new(rel)
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
}

fn dir_stamp_matches(root: &Path, expected: &SyncNoopDirStampProjection) -> bool {
    let full = if expected.rel_path.is_empty() {
        root.to_path_buf()
    } else if is_safe_relative_subpath_str(&expected.rel_path) {
        root.join(&expected.rel_path)
    } else {
        return false;
    };
    let Ok(meta) = std::fs::symlink_metadata(&full) else {
        return false;
    };
    if !meta.is_dir() || std_metadata_is_link_or_reparse(&meta) {
        return false;
    }
    let Some((mtime_sec, mtime_nsec, ctime_sec, ctime_nsec)) = metadata_timestamps_for_stamp(&meta)
    else {
        return false;
    };
    mtime_sec == expected.mtime_sec
        && mtime_nsec == expected.mtime_nsec
        && ctime_sec == expected.ctime_sec
        && ctime_nsec == expected.ctime_nsec
}

fn absent_scan_root_still_missing(root: &Path, rel: &str) -> bool {
    if !is_safe_relative_subpath_str(rel) {
        return false;
    }
    matches!(
        std::fs::symlink_metadata(root.join(rel)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    )
}

fn load_verified_workspace_member_index(
    root: &Path,
    root_canon: &Path,
) -> Option<std::sync::Arc<VerifiedWorkspaceMemberIndex>> {
    let cached = WORKSPACE_ENV_CONTRACT_CACHE.with(|cell| {
        let mut slot = cell.borrow_mut();
        let cache = slot.as_mut()?;
        cache.sync_epoch();
        cache.verified_member_index_by_root.get(root_canon).cloned()
    });
    if let Some(hit) = cached {
        return Some(hit);
    }

    let epoch_before = current_workspace_env_contract_cache_epoch();
    let state_path = root.join(".lpm").join("workspace-sync-noop.json");
    let state_meta = std::fs::symlink_metadata(&state_path).ok()?;
    if !state_meta.is_file() || std_metadata_is_link_or_reparse(&state_meta) {
        return None;
    }
    let (raw, _) = lpm_common::read_regular_file_capped_with_metadata(
        &state_path,
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    let state: SyncNoopStateProjection = serde_json::from_slice(&raw).ok()?;
    if state.schema != WORKSPACE_SYNC_NOOP_SCHEMA
        || state.targets.is_empty()
        || (state.glob_parent_dirs.is_empty() && state.absent_scan_roots.is_empty())
    {
        return None;
    }
    if !optional_file_stamp_matches(&root.join("pnpm-workspace.yaml"), state.pnpm_workspace_yaml)
        || !optional_file_stamp_matches(&root.join(".yarnrc.yml"), state.yarnrc_yml)
    {
        return None;
    }
    if !state
        .glob_parent_dirs
        .iter()
        .all(|dir_stamp| dir_stamp_matches(root, dir_stamp))
    {
        return None;
    }
    if !state
        .absent_scan_roots
        .iter()
        .all(|rel| absent_scan_root_still_missing(root, rel))
    {
        return None;
    }

    let mut has_root_target = false;
    for target in &state.targets {
        if target.rel_path == "." {
            has_root_target = true;
        } else if !is_safe_relative_subpath_str(&target.rel_path) {
            return None;
        }
    }
    if !has_root_target {
        return None;
    }

    let check_chunk = |chunk: &[SyncNoopTargetProjection]| -> bool {
        let mut buf = PathBuf::with_capacity(root.as_os_str().len() + 64);
        for target in chunk {
            buf.clear();
            buf.push(root);
            if target.rel_path != "." {
                buf.push(&target.rel_path);
            }
            buf.push("package.json");
            if !file_stamp_matches(&buf, target.pkg_stamp) {
                return false;
            }
        }
        true
    };

    let worker_count = if state.targets.len() >= 64 {
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(4)
    } else {
        1
    };
    let all_fresh = if worker_count > 1 {
        let chunk_size = state.targets.len().div_ceil(worker_count);
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for chunk in state.targets.chunks(chunk_size) {
                handles.push(scope.spawn(move || check_chunk(chunk)));
            }
            let mut ok = true;
            for handle in handles {
                ok &= handle.join().unwrap_or(false);
            }
            ok
        })
    } else {
        check_chunk(&state.targets)
    };
    if !all_fresh {
        return None;
    }

    let entries = state
        .targets
        .into_iter()
        .map(|target| VerifiedWorkspaceMemberEntry {
            name: (!target.manifest_name_absent && !target.name.is_empty()).then_some(target.name),
            rel_path: target.rel_path,
        })
        .collect();
    let index = std::sync::Arc::new(VerifiedWorkspaceMemberIndex {
        root: root.to_path_buf(),
        entries,
    });
    WORKSPACE_ENV_CONTRACT_CACHE.with(|cell| {
        if let Some(cache) = cell.borrow_mut().as_mut() {
            cache.sync_epoch();
            if cache.epoch == epoch_before {
                cache
                    .verified_member_index_by_root
                    .insert(root_canon.to_path_buf(), std::sync::Arc::clone(&index));
            }
        }
    });
    Some(index)
}

/// Fast O(reachable) workspace env-contract resolver backed by a stamp-verified
/// workspace member table. Returns `None` on any ambiguity, mismatch, error, or
/// stale state so the caller falls back to full `discover_workspace_for_env_contracts`
/// with identical error messages and fail-closed guarantees.
fn try_apply_workspace_env_contract_from_verified_index(
    project_dir: &Path,
    local: Option<&LpmJsonConfig>,
) -> Option<Option<LpmJsonConfig>> {
    let (location, root_package) =
        lpm_workspace::find_workspace_location_with_package(project_dir).ok()??;
    if location.undeclared_project.is_some() {
        return Some(local.cloned());
    }
    let root = location.root;
    let root_canon = root.canonicalize().unwrap_or_else(|_| root.clone());
    let project_canon = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf());
    if project_canon != root_canon
        && let Some(home_canon) = lpm_common::npm_home_dir().map(|h| h.canonicalize().unwrap_or(h))
        && project_canon.starts_with(&home_canon)
        && home_canon.starts_with(&root_canon)
    {
        return Some(local.cloned());
    }

    let index = load_verified_workspace_member_index(&root, &root_canon)?;
    let open_root =
        cap_std::fs::Dir::open_ambient_dir(&root_canon, cap_std::ambient_authority()).ok()?;

    let mut entries_by_name: HashMap<&str, Vec<usize>> =
        HashMap::with_capacity(index.entries.len());
    let mut entry_by_rel: HashMap<String, usize> = HashMap::with_capacity(index.entries.len());
    let mut root_entry_idx: Option<usize> = None;

    for (idx, entry) in index.entries.iter().enumerate() {
        let normalized_rel = entry.rel_path.replace('\\', "/");
        if normalized_rel == "." {
            root_entry_idx = Some(idx);
            continue;
        }
        entry_by_rel.insert(normalized_rel, idx);
        if let Some(name) = entry.name.as_deref()
            && !name.is_empty()
        {
            entries_by_name.entry(name).or_default().push(idx);
        }
    }
    if let Some(root_idx) = root_entry_idx {
        entry_by_rel.insert(".".to_string(), root_idx);
        if let Some(name) = root_package.name.as_deref()
            && !name.is_empty()
        {
            let list = entries_by_name.entry(name).or_default();
            if !list.contains(&root_idx) {
                list.push(root_idx);
            }
        }
    }

    let self_rel = project_canon.strip_prefix(&root_canon).ok()?;
    let self_rel_key = if self_rel.as_os_str().is_empty() {
        ".".to_string()
    } else {
        self_rel.to_string_lossy().replace('\\', "/")
    };
    let &self_idx = entry_by_rel.get(&self_rel_key)?;

    let include_watch_meta = local.is_some();
    let mut parent_dir_cache = CapParentDirCache::default();
    let mut loaded_pkgs: HashMap<usize, lpm_workspace::PackageJson> = HashMap::new();
    let mut no_lpm_json: std::collections::HashSet<usize> = std::collections::HashSet::new();

    let load_node_pkg = |idx: usize,
                         parent_cache: &mut CapParentDirCache,
                         pkgs: &mut HashMap<usize, lpm_workspace::PackageJson>,
                         no_lpm: &mut std::collections::HashSet<usize>|
     -> Option<()> {
        if pkgs.contains_key(&idx) {
            return Some(());
        }
        let entry = &index.entries[idx];
        if entry.rel_path == "." {
            pkgs.insert(idx, root_package.clone());
            return Some(());
        }
        let dir = parent_cache
            .open_dir_cached(&open_root, Path::new(&entry.rel_path))
            .ok()?;
        let meta = dir.symlink_metadata("package.json").ok()?;
        if !meta.is_file() || cap_metadata_is_link_or_reparse(&meta) {
            return None;
        }
        if !include_watch_meta
            && matches!(
                dir.symlink_metadata("lpm.json"),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound
            )
        {
            no_lpm.insert(idx);
        }
        let file = dir.open("package.json").ok()?;
        let display_path = root_canon.join(&entry.rel_path).join("package.json");
        let content = lpm_common::read_text_file_capped_from_open_file_with_known_size(
            file.into_std(),
            &display_path,
            CONFIG_FILE_SIZE_CAP_BYTES,
            meta.len(),
        )
        .ok()?;
        let pkg = lpm_workspace::parse_env_contract_package_json(&content, &display_path).ok()?;
        if pkg.name.as_deref().filter(|s| !s.is_empty()) != entry.name.as_deref() {
            return None;
        }
        pkgs.insert(idx, pkg);
        Some(())
    };

    let mut visited: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut queue: std::collections::VecDeque<usize> = std::collections::VecDeque::new();
    let enqueue_deps = |from_idx: usize,
                        parent_cache: &mut CapParentDirCache,
                        pkgs: &mut HashMap<usize, lpm_workspace::PackageJson>,
                        no_lpm: &mut std::collections::HashSet<usize>,
                        visited: &mut std::collections::HashSet<usize>,
                        queue: &mut std::collections::VecDeque<usize>|
     -> Option<()> {
        load_node_pkg(from_idx, parent_cache, pkgs, no_lpm)?;
        let from_rel = &index.entries[from_idx].rel_path;
        let declarer_dir = if from_rel == "." {
            root_canon.clone()
        } else {
            root_canon.join(from_rel)
        };
        let edges: Vec<(String, String)> = {
            let pkg = &pkgs[&from_idx];
            let mut edges: Vec<(String, String)> = pkg
                .dependencies
                .iter()
                .chain(pkg.optional_dependencies.iter())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (k, v) in &pkg.peer_dependencies {
                let is_optional_peer = pkg
                    .peer_dependencies_meta
                    .get(k)
                    .is_some_and(|meta| meta.optional);
                if !is_optional_peer {
                    edges.push((k.clone(), v.clone()));
                }
            }
            edges.sort_unstable();
            edges
        };

        for (dep_key, spec) in edges {
            let mut trimmed = spec.trim();
            if trimmed.starts_with("catalog:") {
                let resolved = lpm_workspace::resolve_catalog_reference(
                    &dep_key,
                    trimmed,
                    &root_package.catalogs,
                )
                .ok()?;
                let Some(resolved_spec) = resolved else {
                    continue;
                };
                trimmed = resolved_spec.trim();
            }

            let rel_path = lpm_workspace::workspace_relative_path(trimmed)
                .or_else(|| trimmed.strip_prefix("file:"))
                .or_else(|| trimmed.strip_prefix("link:"));
            let target = if let Some(rel) = rel_path {
                let candidate = declarer_dir.join(rel);
                if let Ok(canon) = candidate.canonicalize()
                    && let Ok(stripped) = canon.strip_prefix(&root_canon)
                {
                    let key = if stripped.as_os_str().is_empty() {
                        ".".to_string()
                    } else {
                        stripped.to_string_lossy().replace('\\', "/")
                    };
                    Some(*entry_by_rel.get(&key)?)
                } else {
                    None
                }
            } else if let Some(ws_rest) = trimmed.strip_prefix("workspace:") {
                let (target_name, version_part) = if let Some(after_at) = ws_rest.strip_prefix('@')
                {
                    if let Some(slash) = after_at.find('/') {
                        let tail = &after_at[slash + 1..];
                        if let Some(ver_at) = tail.find('@') {
                            let name_end = 1 + slash + 1 + ver_at;
                            (&ws_rest[..name_end], &ws_rest[name_end + 1..])
                        } else {
                            (dep_key.as_str(), ws_rest)
                        }
                    } else {
                        (dep_key.as_str(), ws_rest)
                    }
                } else if let Some((pkg, ver)) = ws_rest.split_once('@')
                    && !pkg.is_empty()
                {
                    (pkg, ver)
                } else {
                    (dep_key.as_str(), ws_rest)
                };
                let [single] = entries_by_name.get(target_name).map(Vec::as_slice)? else {
                    return None;
                };
                if !matches!(version_part, "" | "*" | "^" | "~") {
                    load_node_pkg(*single, parent_cache, pkgs, no_lpm)?;
                    let member_ver = pkgs[single].version.as_deref().unwrap_or("0.0.0");
                    let canonical_spec = format!("workspace:{version_part}");
                    lpm_workspace::validate_workspace_protocol_version(
                        target_name,
                        &canonical_spec,
                        member_ver,
                    )
                    .ok()?;
                }
                Some(*single)
            } else if trimmed.starts_with("npm:")
                || trimmed.starts_with("portal:")
                || trimmed.starts_with("patch:")
                || trimmed.starts_with("git+")
                || trimmed.starts_with("git:")
                || trimmed.starts_with("http:")
                || trimmed.starts_with("https:")
                || trimmed.starts_with("github:")
            {
                None
            } else if let Some(nodes) = entries_by_name.get(dep_key.as_str()) {
                if nodes.len() != 1 {
                    return None;
                }
                let single = nodes[0];
                load_node_pkg(single, parent_cache, pkgs, no_lpm)?;
                let member_ver = pkgs[&single].version.as_deref().unwrap_or("0.0.0");
                lpm_workspace::version_satisfies_range(member_ver, trimmed).then_some(single)
            } else {
                None
            };

            if let Some(target) = target
                && target != self_idx
                && visited.insert(target)
            {
                queue.push_back(target);
            }
        }
        Some(())
    };

    enqueue_deps(
        self_idx,
        &mut parent_dir_cache,
        &mut loaded_pkgs,
        &mut no_lpm_json,
        &mut visited,
        &mut queue,
    )?;
    while let Some(current) = queue.pop_front() {
        enqueue_deps(
            current,
            &mut parent_dir_cache,
            &mut loaded_pkgs,
            &mut no_lpm_json,
            &mut visited,
            &mut queue,
        )?;
    }

    if visited.is_empty() {
        return Some(local.cloned());
    }

    let mut dep_nodes: Vec<usize> = visited.into_iter().collect();
    dep_nodes.sort_by(|&a, &b| {
        index.entries[a]
            .name
            .cmp(&index.entries[b].name)
            .then_with(|| index.entries[a].rel_path.cmp(&index.entries[b].rel_path))
    });

    let mut dep_loaded: Vec<(String, String, std::sync::Arc<EnvSchema>)> = Vec::new();
    let mut evaluated_deps: Vec<EvaluatedDep<usize>> = Vec::with_capacity(dep_nodes.len());

    let node_name_and_rel = |idx: usize| -> (String, String) {
        let entry = &index.entries[idx];
        if entry.rel_path == "." {
            let name = root_package.name.clone().unwrap_or_else(|| ".".to_string());
            (name, ".".to_string())
        } else {
            let rel = entry.rel_path.replace('\\', "/");
            let name = entry.name.clone().unwrap_or_else(|| rel.clone());
            (name, rel)
        }
    };

    for idx in dep_nodes {
        let rel = &index.entries[idx].rel_path;
        if !include_watch_meta && no_lpm_json.contains(&idx) {
            evaluated_deps.push(EvaluatedDep {
                key: idx,
                dep_canon: None,
                loaded: None,
                lpm_json_digest: None,
            });
            continue;
        }
        if !include_watch_meta
            && let Ok(opened_dep) = parent_dir_cache.open_dir_cached(&open_root, Path::new(rel))
            && matches!(
                opened_dep.symlink_metadata("lpm.json"),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound
            )
        {
            evaluated_deps.push(EvaluatedDep {
                key: idx,
                dep_canon: None,
                loaded: None,
                lpm_json_digest: None,
            });
            continue;
        }
        let dep_dir = if rel == "." {
            root_canon.clone()
        } else {
            root_canon.join(rel)
        };
        let dep_canon = dep_dir.canonicalize().ok()?;
        if !dep_canon.starts_with(&root_canon) {
            return None;
        }
        let (loaded, lpm_json_digest) = read_dependency_env_schema(&dep_canon).ok()?;
        if let Some(loaded_ref) = loaded.as_ref()
            && (!loaded_ref.schema.is_empty()
                || !loaded_ref.schema.groups.is_empty()
                || loaded_ref.schema.strict_closure)
        {
            let (name, rel_str) = node_name_and_rel(idx);
            dep_loaded.push((name, rel_str, std::sync::Arc::clone(&loaded_ref.schema)));
        }
        evaluated_deps.push(EvaluatedDep {
            key: idx,
            dep_canon: Some(dep_canon),
            loaded,
            lpm_json_digest,
        });
    }

    if dep_loaded.is_empty() && !include_watch_meta {
        return Some(None);
    }

    let mut dep_paths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut dep_watch_dirs: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    let mut dep_freshness: Vec<DependencySchemaFreshness> =
        Vec::with_capacity(evaluated_deps.len());
    let mut manifest_paths: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    manifest_paths.insert(project_canon.join("package.json"));
    manifest_paths.insert(root_canon.join("package.json"));

    for EvaluatedDep {
        key: idx,
        dep_canon: dep_canon_opt,
        loaded,
        lpm_json_digest,
    } in evaluated_deps
    {
        let dep_canon = match dep_canon_opt {
            Some(canon) => canon,
            None => {
                let rel = &index.entries[idx].rel_path;
                let dep_dir = if rel == "." {
                    root_canon.clone()
                } else {
                    root_canon.join(rel)
                };
                dep_dir.canonicalize().ok()?
            }
        };
        dep_watch_dirs.insert(dep_canon.clone());
        dep_paths.insert(dep_canon.join("lpm.json").to_string_lossy().into_owned());
        let dep_pkg_json = dep_canon.join("package.json");
        dep_paths.insert(dep_pkg_json.to_string_lossy().into_owned());
        manifest_paths.insert(dep_pkg_json);
        if let Some(loaded) = loaded {
            for fragment in &loaded.fragment_paths {
                if let Some(parent) = Path::new(fragment).parent() {
                    dep_watch_dirs.insert(parent.to_path_buf());
                }
            }
            dep_paths.extend(loaded.fragment_paths.iter().cloned());
            dep_freshness.push(DependencySchemaFreshness {
                dir: dep_canon,
                lpm_json_digest: Some(loaded.lpm_json_digest),
                snapshot: Some(loaded.snapshot),
            });
        } else {
            dep_freshness.push(DependencySchemaFreshness {
                dir: dep_canon,
                lpm_json_digest,
                snapshot: None,
            });
        }
    }

    let mut manifest_digests = Vec::with_capacity(manifest_paths.len());
    for manifest_path in manifest_paths {
        let digest = read_manifest_digest(&manifest_path).ok()?;
        manifest_digests.push((manifest_path, digest));
    }

    let local_schema = local.and_then(|cfg| cfg.env_schema.as_ref());
    let local_fp = local
        .and_then(|cfg| cfg.env_schema_resolution.as_ref())
        .map(|res| res.fingerprint);

    if dep_loaded.is_empty() {
        let mut effective = local?.clone();
        effective.env_contract_origins = Some(WorkspaceEnvContractMeta {
            var_origins: std::collections::BTreeMap::new(),
            group_origins: std::collections::BTreeMap::new(),
            contributing_packages: Vec::new(),
            dependency_schema_paths: dep_paths.into_iter().collect(),
            dependency_watch_dirs: dep_watch_dirs.into_iter().collect(),
            dependency_freshness: dep_freshness,
            manifest_digests,
            composed_fingerprint: local_fp.unwrap_or([0u8; 32]),
        });
        return Some(Some(effective));
    }

    let (consumer_name, consumer_rel_path) = node_name_and_rel(self_idx);
    let mut contributors: Vec<lpm_env::EnvContractContributor<'_>> =
        Vec::with_capacity(dep_loaded.len() + usize::from(local_schema.is_some()));
    for (name, rel, schema) in &dep_loaded {
        contributors.push(lpm_env::EnvContractContributor {
            package_name: name,
            member_path: rel,
            is_consumer: false,
            schema: schema.as_ref(),
        });
    }
    if let Some(local_schema) = local_schema {
        contributors.push(lpm_env::EnvContractContributor {
            package_name: &consumer_name,
            member_path: &consumer_rel_path,
            is_consumer: true,
            schema: local_schema,
        });
    }
    let composed = lpm_env::compose_env_contracts(&contributors).ok()?;
    let composed_fingerprint =
        canonical_schema_fingerprint(&composed.schema, &composed.contributing_packages, local_fp);
    let mut effective = local.cloned().unwrap_or_default();
    effective.env_schema = Some(composed.schema);
    effective.env_contract_origins = Some(WorkspaceEnvContractMeta {
        var_origins: composed.var_origins,
        group_origins: composed.group_origins,
        contributing_packages: composed.contributing_packages,
        dependency_schema_paths: dep_paths.into_iter().collect(),
        dependency_watch_dirs: dep_watch_dirs.into_iter().collect(),
        dependency_freshness: dep_freshness,
        manifest_digests,
        composed_fingerprint,
    });
    Some(Some(effective))
}

fn discover_workspace_for_env_contracts_cached(
    project_dir: &Path,
) -> Result<Option<std::sync::Arc<lpm_workspace::EnvContractWorkspace>>, String> {
    let cached = WORKSPACE_ENV_CONTRACT_CACHE.with(|cell| {
        let mut slot = cell.borrow_mut();
        let cache = slot.as_mut()?;
        cache.sync_epoch();
        cache.discovered_by_start.get(project_dir).cloned()
    });
    if let Some(hit) = cached {
        return Ok(hit);
    }
    let epoch_before = current_workspace_env_contract_cache_epoch();
    let discovered = lpm_workspace::discover_workspace_for_env_contracts(project_dir)
        .map_err(|err| format!("failed to discover workspace: {err}"))?
        .map(std::sync::Arc::new);
    WORKSPACE_ENV_CONTRACT_CACHE.with(|cell| {
        if let Some(cache) = cell.borrow_mut().as_mut() {
            cache.sync_epoch();
            if cache.epoch == epoch_before {
                cache
                    .discovered_by_start
                    .insert(project_dir.to_path_buf(), discovered.clone());
            }
        }
    });
    Ok(discovered)
}

/// Apply monotonic workspace dependency `envSchema` composition onto a loaded
/// `LpmJsonConfig`. Never inherits `vault`, `env`, or `environments`.
pub fn apply_workspace_env_contract(
    project_dir: &Path,
    local: Option<LpmJsonConfig>,
    workspace: Option<&lpm_workspace::Workspace>,
) -> Result<Option<LpmJsonConfig>, String> {
    match workspace {
        Some(ws) => WorkspaceEnvContractResolver::new(ws).apply(project_dir, local),
        None => {
            if local.is_none() {
                let cached = WORKSPACE_ENV_CONTRACT_CACHE.with(|cell| {
                    let mut slot = cell.borrow_mut();
                    let cache = slot.as_mut()?;
                    cache.sync_epoch();
                    cache.no_local_apply_by_project.get(project_dir).cloned()
                });
                if let Some(hit) = cached {
                    return hit;
                }
                let epoch_before = current_workspace_env_contract_cache_epoch();
                let result = (|| -> Result<Option<LpmJsonConfig>, String> {
                    if !package_has_runtime_deps(project_dir)? {
                        return Ok(None);
                    }
                    if let Some(fast) =
                        try_apply_workspace_env_contract_from_verified_index(project_dir, None)
                    {
                        return Ok(fast);
                    }
                    let discovered = discover_workspace_for_env_contracts_cached(project_dir)?;
                    match discovered.as_deref() {
                        Some(discovered) => {
                            WorkspaceEnvContractResolver::from_discovered(discovered)
                                .apply(project_dir, None)
                        }
                        None => Ok(None),
                    }
                })();
                WORKSPACE_ENV_CONTRACT_CACHE.with(|cell| {
                    if let Some(cache) = cell.borrow_mut().as_mut() {
                        cache.sync_epoch();
                        if cache.epoch == epoch_before {
                            cache
                                .no_local_apply_by_project
                                .insert(project_dir.to_path_buf(), result.clone());
                        }
                    }
                });
                return result;
            }
            if !package_has_runtime_deps(project_dir)? {
                return Ok(local);
            }
            if let Some(fast) =
                try_apply_workspace_env_contract_from_verified_index(project_dir, local.as_ref())
            {
                return Ok(fast);
            }
            let discovered = discover_workspace_for_env_contracts_cached(project_dir)?;
            match discovered.as_deref() {
                Some(discovered) => WorkspaceEnvContractResolver::from_discovered(discovered)
                    .apply(project_dir, local),
                None => Ok(local),
            }
        }
    }
}

/// Read `lpm.json` for `project_dir` and compose any internal workspace
/// dependency `envSchema` contracts monotonically, preserving whether any
/// failure came from reading `lpm.json` vs composing workspace contracts.
pub fn read_lpm_json_with_workspace_env_contract_typed(
    project_dir: &Path,
) -> Result<Option<LpmJsonConfig>, LpmJsonContractError> {
    let cached = WORKSPACE_ENV_CONTRACT_CACHE.with(|cell| {
        let mut slot = cell.borrow_mut();
        let cache = slot.as_mut()?;
        cache.sync_epoch();
        cache.read_typed_by_project.get(project_dir).cloned()
    });
    if let Some(hit) = cached {
        return hit;
    }
    let epoch_before = current_workspace_env_contract_cache_epoch();
    let result = (|| -> Result<Option<LpmJsonConfig>, LpmJsonContractError> {
        let local = read_lpm_json_detailed(project_dir).map_err(|err| match err {
            ConfigReadError::UnknownKey {
                path,
                key,
                did_you_mean,
            } => LpmJsonContractError::UnknownKey(Box::new(
                lpm_common::error::UnknownConfigKeyError {
                    file: "lpm.json".to_string(),
                    path,
                    key,
                    did_you_mean,
                },
            )),
            ConfigReadError::InvalidCacheEnv {
                path,
                pattern,
                message,
            } => LpmJsonContractError::InvalidCacheEnv(Box::new(
                lpm_common::error::InvalidCacheEnvError {
                    path,
                    pattern,
                    message,
                },
            )),
            other => LpmJsonContractError::Read(other.to_string()),
        })?;
        apply_workspace_env_contract(project_dir, local, None)
            .map_err(LpmJsonContractError::Contract)
    })();
    WORKSPACE_ENV_CONTRACT_CACHE.with(|cell| {
        if let Some(cache) = cell.borrow_mut().as_mut() {
            cache.sync_epoch();
            if cache.epoch == epoch_before {
                cache
                    .read_typed_by_project
                    .insert(project_dir.to_path_buf(), result.clone());
            }
        }
    });
    result
}

/// Read `lpm.json` for `project_dir` and compose any internal workspace
/// dependency `envSchema` contracts monotonically.
pub fn read_lpm_json_with_workspace_env_contract(
    project_dir: &Path,
) -> Result<Option<LpmJsonConfig>, String> {
    read_lpm_json_with_workspace_env_contract_typed(project_dir).map_err(|err| err.to_string())
}

/// Resolve `envSchema` definitions for `lpm env schema`, composing internal
/// workspace dependency contracts when present.
pub fn resolve_effective_schema_definition(
    project_dir: &Path,
) -> Result<EffectiveSchemaDefinition, EffectiveSchemaError> {
    let local_lpm_missing = matches!(
        std::fs::symlink_metadata(project_dir.join("lpm.json")),
        Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
    );
    let local_result = resolve_schema_definition(project_dir);
    let local = match local_result {
        Ok(resolved) => Some(resolved),
        Err(err)
            if err.diagnostic.code == "env.schema_missing"
                || (err.diagnostic.code == "env.root_unreadable" && local_lpm_missing) =>
        {
            let has_deps = package_has_runtime_deps(project_dir).map_err(|message| {
                EffectiveSchemaError::DependencyRead {
                    package: "package.json".to_string(),
                    message,
                }
            })?;
            if has_deps {
                let discovered = lpm_workspace::discover_workspace_for_env_contracts(project_dir)
                    .map_err(|ws_err| EffectiveSchemaError::DependencyRead {
                    package: "workspace".to_string(),
                    message: format!("failed to discover workspace: {ws_err}"),
                })?;
                if let Some(discovered) = discovered
                    && let Some(output) = WorkspaceEnvContractResolver::from_discovered(&discovered)
                        .compose(project_dir, None)?
                    && let Some(composed) = output.composed
                {
                    let fingerprint = canonical_schema_fingerprint(
                        &composed.schema,
                        &composed.contributing_packages,
                        None,
                    );
                    return Ok(EffectiveSchemaDefinition {
                        schema: composed.schema,
                        local: None,
                        contract_origins: Some(WorkspaceEnvContractMeta {
                            var_origins: composed.var_origins,
                            group_origins: composed.group_origins,
                            contributing_packages: composed.contributing_packages,
                            dependency_schema_paths: output.dependency_schema_paths,
                            dependency_watch_dirs: output.dependency_watch_dirs,
                            dependency_freshness: output.dependency_freshness,
                            manifest_digests: output.manifest_digests,
                            composed_fingerprint: fingerprint,
                        }),
                        fingerprint,
                    });
                }
            }
            return Err(EffectiveSchemaError::Source(Box::new(err)));
        }
        Err(err) => return Err(EffectiveSchemaError::Source(Box::new(err))),
    };

    let local = local.expect("local resolved");
    let has_deps = package_has_runtime_deps(project_dir).map_err(|message| {
        EffectiveSchemaError::DependencyRead {
            package: "package.json".to_string(),
            message,
        }
    })?;
    if has_deps {
        let discovered =
            lpm_workspace::discover_workspace_for_env_contracts(project_dir).map_err(|ws_err| {
                EffectiveSchemaError::DependencyRead {
                    package: "workspace".to_string(),
                    message: format!("failed to discover workspace: {ws_err}"),
                }
            })?;
        if let Some(discovered) = discovered
            && let Some(output) = WorkspaceEnvContractResolver::from_discovered(&discovered)
                .compose(project_dir, Some(&local.schema))?
            && let Some(composed) = output.composed
        {
            let fingerprint = canonical_schema_fingerprint(
                &composed.schema,
                &composed.contributing_packages,
                Some(local.fingerprint),
            );
            return Ok(EffectiveSchemaDefinition {
                schema: composed.schema,
                local: Some(local),
                contract_origins: Some(WorkspaceEnvContractMeta {
                    var_origins: composed.var_origins,
                    group_origins: composed.group_origins,
                    contributing_packages: composed.contributing_packages,
                    dependency_schema_paths: output.dependency_schema_paths,
                    dependency_watch_dirs: output.dependency_watch_dirs,
                    dependency_freshness: output.dependency_freshness,
                    manifest_digests: output.manifest_digests,
                    composed_fingerprint: fingerprint,
                }),
                fingerprint,
            });
        }
    }

    let fingerprint = local.fingerprint;
    let schema = local.schema.clone();
    Ok(EffectiveSchemaDefinition {
        schema,
        local: Some(local),
        contract_origins: None,
        fingerprint,
    })
}

/// Configuration for `lpm check`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(deny_unknown_fields)]
pub struct CheckConfig {
    /// Default type-check engine (`"tsc"` or `"tsgo"`). Overridden by `--engine`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<CheckEngineConfig>,
}

impl<'de> Deserialize<'de> for CheckConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &["engine"];

        struct CheckVisitor;

        impl<'de> Visitor<'de> for CheckVisitor {
            type Value = CheckConfig;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a check configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut config = CheckConfig::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "engine" => config.engine = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(
                                lpm_common::error::format_unknown_key_serde_error(other, KNOWN),
                            ));
                        }
                    }
                }
                Ok(config)
            }
        }

        deserializer.deserialize_map(CheckVisitor)
    }
}

/// Type-check engine selectable in `lpm.json > check.engine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CheckEngineConfig {
    Tsc,
    Tsgo,
}

fn deserialize_unique_services<'de, D>(
    deserializer: D,
) -> Result<HashMap<String, ServiceConfig>, D::Error>
where
    D: Deserializer<'de>,
{
    struct UniqueServicesVisitor;

    impl<'de> Visitor<'de> for UniqueServicesVisitor {
        type Value = HashMap<String, ServiceConfig>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an object with unique service names")
        }

        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut services = HashMap::with_capacity(access.size_hint().unwrap_or(0));
            while let Some((name, service)) = access.next_entry::<String, ServiceConfig>()? {
                if services.insert(name.clone(), service).is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate service `{name}`"
                    )));
                }
            }
            Ok(services)
        }
    }

    deserializer.deserialize_map(UniqueServicesVisitor)
}

/// Advisory repo hint suggesting a built-in Through LPM preset and optional task action for a key.
/// Never accepts hosts, placements, path policies, or custom CAs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct BrokerSuggestion {
    /// Built-in broker preset identifier (e.g. `"cloudflare"`, `"stripe"`, `"postgresql"`).
    pub preset_id: String,
    /// Optional built-in task/capability identifier scoped to `preset_id` (e.g. `"read-dns-records"` for `"cloudflare"`, `"connect-read-only"` for `"postgresql"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Optional short sanitized explanation (at most 240 UTF-8 bytes) shown in Vault before user review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub const MAX_BROKER_SUGGESTIONS: usize = 64;
pub const MAX_BROKER_SUGGESTION_REASON_BYTES: usize = 240;

pub fn is_known_broker_suggestion_preset(preset_id: &str) -> bool {
    preset_id == "postgresql" || lpm_vault::KNOWN_HTTP_PRESETS.contains(&preset_id)
}

pub fn is_known_broker_suggestion_action(preset_id: &str, action: &str) -> bool {
    match preset_id {
        "cloudflare" => matches!(action, "read-dns-records" | "use-api"),
        "postgresql" => matches!(action, "connect-read-only" | "connect"),
        other if other != "prisma-accelerate" && lpm_vault::KNOWN_HTTP_PRESETS.contains(&other) => {
            action == "use-api"
        }
        _ => false,
    }
}

fn validate_broker_suggestions(
    suggestions: &HashMap<String, BrokerSuggestion>,
) -> Result<(), ConfigReadError> {
    if suggestions.len() > MAX_BROKER_SUGGESTIONS {
        return Err(format!(
            "invalid lpm.json data: brokerSuggestions may declare at most {MAX_BROKER_SUGGESTIONS} entries"
        )
        .into());
    }
    for (key, suggestion) in suggestions {
        if !lpm_env::is_valid_env_var_name(key) {
            return Err(format!(
                "invalid lpm.json data: brokerSuggestions key {key:?} is not a valid environment variable name"
            )
            .into());
        }
        if !is_known_broker_suggestion_preset(&suggestion.preset_id) {
            return Err(format!(
                "invalid lpm.json data: brokerSuggestions.{key}.presetId {:?} is not a built-in LPM preset",
                suggestion.preset_id
            )
            .into());
        }
        if let Some(action) = &suggestion.action
            && !is_known_broker_suggestion_action(&suggestion.preset_id, action)
        {
            return Err(format!(
                "invalid lpm.json data: brokerSuggestions.{key}.action {:?} is not a built-in action for preset {:?}",
                action, suggestion.preset_id
            )
            .into());
        }
        if let Some(reason) = &suggestion.reason
            && (reason.len() > MAX_BROKER_SUGGESTION_REASON_BYTES
                || reason
                    .chars()
                    .any(lpm_broker_protocol::is_disallowed_ui_char))
        {
            return Err(format!(
                "invalid lpm.json data: brokerSuggestions.{key}.reason must be at most {MAX_BROKER_SUGGESTION_REASON_BYTES} bytes without control or bidi characters"
            )
            .into());
        }
    }
    Ok(())
}

/// Cloud sync metadata maintained by `lpm env`.
#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct VaultSyncConfig {
    #[serde(default)]
    pub personal_version: Option<i32>,

    #[serde(default)]
    pub personal_synced_at: Option<String>,

    #[serde(default)]
    pub org_versions: HashMap<String, i32>,

    #[serde(default)]
    pub org_synced_at: HashMap<String, String>,

    #[serde(default)]
    /// Registry property names must equal their canonical runtime URL representation. The 2,048
    /// limit is measured in UTF-8 bytes; JSON Schema can validate URI shape but not canonical form.
    #[schemars(extend(
        "maxProperties" = 64,
        "propertyNames" = {"type": "string", "minLength": 1, "maxLength": 2048, "pattern": "^https?://"}
    ))]
    pub personal_platform_bindings: Option<HashMap<String, VaultSyncPrincipalBinding>>,

    #[serde(default)]
    pub authority_checkpoints: Option<VaultSyncAuthorityCheckpoints>,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct VaultSyncPrincipalBinding {
    /// The runtime requires a canonical HTTP(S) URL with no credentials, query, fragment, or
    /// trailing slash. The 2,048 limit is measured in UTF-8 bytes at runtime.
    #[schemars(
        length(min = 1, max = 2048),
        extend("format" = "uri", "pattern" = "^https?://")
    )]
    pub registry_url: String,

    /// The runtime limit is 128 UTF-8 bytes, which is stricter than JSON Schema `maxLength` for
    /// multibyte Unicode values.
    #[schemars(
        length(min = 1, max = 128),
        regex(pattern = r"^[^\x00-\x1F\x7F-\x9F]+$")
    )]
    pub principal_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct VaultSyncAuthorityCheckpoint {
    #[schemars(range(min = 1, max = 2_147_483_647))]
    pub version: i32,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub synced_at: Option<String>,
}

/// Per-principal checkpoints for one Registry. The runtime also enforces one global limit of 64
/// checkpoint leaves across every personal and organization Registry map.
#[derive(Debug, Clone, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(transparent)]
pub struct VaultSyncPrincipalCheckpoints(
    #[schemars(extend(
        "maxProperties" = 64,
        "propertyNames" = {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[^\\u0000-\\u001F\\u007F-\\u009F]+$"}
    ))]
    pub HashMap<String, VaultSyncAuthorityCheckpoint>,
);

#[derive(Debug, Clone, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(transparent)]
pub struct VaultSyncRegistryCheckpoints(
    /// Registry property names must also equal their canonical runtime URL representation. JSON
    /// Schema can validate URI shape but cannot express URL canonicalization.
    #[schemars(extend(
        "maxProperties" = 64,
        "propertyNames" = {
            "type": "string",
            "format": "uri",
            "minLength": 1,
            "maxLength": 2048,
            "pattern": "^https?://"
        }
    ))]
    pub HashMap<String, VaultSyncPrincipalCheckpoints>,
);

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(deny_unknown_fields)]
pub struct VaultSyncAuthorityCheckpoints {
    #[serde(default)]
    pub personal: VaultSyncRegistryCheckpoints,

    #[serde(default)]
    #[schemars(extend(
        "maxProperties" = 64,
        "propertyNames" = {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[^\\u0000-\\u001F\\u007F-\\u009F]+$"}
    ))]
    pub organizations: HashMap<String, VaultSyncRegistryCheckpoints>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemoteCacheFieldsSet {
    pub enabled: bool,
    pub provider: bool,
    pub env_include: bool,
    pub env_allow_secrets: bool,
}

#[derive(Default)]
struct RemoteCacheEnvPatch {
    include: Option<Vec<String>>,
    exclude: Option<Vec<String>>,
    allow_secrets: Option<bool>,
}

impl RemoteCacheEnvPatch {
    fn into_config(self) -> (RemoteCacheEnvConfig, bool, bool) {
        let include_set = self.include.is_some();
        let allow_secrets_set = self.allow_secrets.is_some();
        (
            RemoteCacheEnvConfig {
                include: self.include.unwrap_or_default(),
                exclude: self.exclude.unwrap_or_default(),
                allow_secrets: self.allow_secrets.unwrap_or(false),
                root_policy: None,
            },
            include_set,
            allow_secrets_set,
        )
    }
}

impl<'de> Deserialize<'de> for RemoteCacheEnvPatch {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &["include", "exclude", "allowSecrets"];

        struct EnvVisitor;

        impl<'de> Visitor<'de> for EnvVisitor {
            type Value = RemoteCacheEnvPatch;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a remoteCache.env configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut patch = RemoteCacheEnvPatch::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "include" => patch.include = Some(access.next_value()?),
                        "exclude" => patch.exclude = Some(access.next_value()?),
                        "allowSecrets" => patch.allow_secrets = Some(access.next_value()?),
                        other => {
                            return Err(serde::de::Error::custom(
                                lpm_common::error::format_unknown_key_serde_error(other, KNOWN),
                            ));
                        }
                    }
                }
                Ok(patch)
            }
        }

        deserializer.deserialize_map(EnvVisitor)
    }
}

#[derive(Default)]
struct RemoteCachePatch {
    enabled: Option<bool>,
    provider: Option<RemoteCacheProvider>,
    team: Option<String>,
    url: Option<String>,
    max_artifact_mib: Option<u64>,
    signature: bool,
    read_only: bool,
    env: RemoteCacheEnvPatch,
}

impl<'de> Deserialize<'de> for RemoteCachePatch {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &[
            "enabled",
            "provider",
            "team",
            "url",
            "maxArtifactMib",
            "signature",
            "readOnly",
            "env",
        ];

        struct RemoteCacheVisitor;

        impl<'de> Visitor<'de> for RemoteCacheVisitor {
            type Value = RemoteCachePatch;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a remoteCache configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut patch = RemoteCachePatch::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "enabled" => patch.enabled = Some(access.next_value()?),
                        "provider" => patch.provider = Some(access.next_value()?),
                        "team" => patch.team = access.next_value()?,
                        "url" => patch.url = access.next_value()?,
                        "maxArtifactMib" => patch.max_artifact_mib = access.next_value()?,
                        "signature" => patch.signature = access.next_value()?,
                        "readOnly" => patch.read_only = access.next_value()?,
                        "env" => patch.env = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(
                                lpm_common::error::format_unknown_key_serde_error(other, KNOWN),
                            ));
                        }
                    }
                }
                Ok(patch)
            }
        }

        deserializer.deserialize_map(RemoteCacheVisitor)
    }
}

impl RemoteCachePatch {
    fn into_config(self) -> (RemoteCacheConfig, RemoteCacheFieldsSet) {
        let (env, env_include, env_allow_secrets) = self.env.into_config();
        let fields_set = RemoteCacheFieldsSet {
            enabled: self.enabled.is_some(),
            provider: self.provider.is_some(),
            env_include,
            env_allow_secrets,
        };
        let config = RemoteCacheConfig {
            enabled: self.enabled.unwrap_or(false),
            provider: self.provider.unwrap_or_default(),
            team: self.team,
            url: self.url,
            max_artifact_mib: self.max_artifact_mib,
            signature: self.signature,
            read_only: self.read_only,
            env,
        };
        (config, fields_set)
    }
}

/// Hosted cache configuration in `lpm.json`.
#[derive(Debug, Clone, Default, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(deny_unknown_fields)]
pub struct RemoteCacheConfig {
    /// Enable hosted task cache reads and writes for cache-enabled tasks.
    #[serde(default)]
    pub enabled: bool,

    /// The service that holds the cache: `lpm` (the default) for the LPM
    /// registry or the server at `url`, `vercel` for Vercel Remote Cache, or
    /// `github` for the GitHub Actions cache of the repository a workflow runs in.
    #[serde(default)]
    pub provider: RemoteCacheProvider,

    /// Organization slug/team namespace. Omit for the authenticated personal namespace.
    /// With the `vercel` provider, the Vercel team's slug or ID (`team_…`); omit it
    /// for a token scoped to one team. Not used with the `github` provider.
    #[serde(default)]
    pub team: Option<String>,

    /// Remote cache service URL. Defaults to the configured LPM registry plus `/v8`.
    /// Not used with the `vercel` or `github` provider.
    #[serde(default)]
    pub url: Option<String>,

    /// The largest artifact, in MiB, that the `github` provider uploads or
    /// restores. Defaults to 100.
    #[serde(default, rename = "maxArtifactMib")]
    #[schemars(range(min = 1, max = 500))]
    pub max_artifact_mib: Option<u64>,

    /// Require HMAC tags on downloads and attach them to uploads.
    #[serde(default)]
    pub signature: bool,

    /// Read remote artifacts but do not upload newly produced artifacts.
    #[serde(default, rename = "readOnly")]
    pub read_only: bool,

    /// Controls which loaded environment variables may be used with remote uploads.
    #[serde(default)]
    pub env: RemoteCacheEnvConfig,
}

impl<'de> Deserialize<'de> for RemoteCacheConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        RemoteCachePatch::deserialize(deserializer).map(|patch| patch.into_config().0)
    }
}

/// The service that holds a project's remote task cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RemoteCacheProvider {
    /// The LPM registry's cache, or the cache server at `remoteCache.url`.
    #[default]
    Lpm,
    /// Vercel Remote Cache, the cache Turborepo uses, without Turborepo.
    Vercel,
    /// The GitHub Actions cache, the storage behind `actions/cache`, for the
    /// repository a workflow runs in.
    Github,
}

impl RemoteCacheProvider {
    /// The name `lpm.json` and `LPM_REMOTE_CACHE_PROVIDER` give it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lpm => "lpm",
            Self::Vercel => "vercel",
            Self::Github => "github",
        }
    }
}

/// Env safety controls for hosted task cache uploads.
#[derive(Debug, Clone, Default, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(deny_unknown_fields)]
pub struct RemoteCacheEnvConfig {
    /// Variable-name patterns explicitly allowed for remote uploads.
    #[serde(default)]
    pub include: Vec<String>,

    /// Variable-name patterns that block remote uploads.
    #[serde(default)]
    pub exclude: Vec<String>,

    /// Permit secret-looking variable names after explicit project opt-in.
    #[serde(default, rename = "allowSecrets")]
    pub allow_secrets: bool,

    /// Workspace-root env policy enforced alongside this member's policy so
    /// member `include` rules cannot unblock secret-looking or declared-secret
    /// variables that the workspace root blocks.
    #[serde(skip)]
    #[schemars(skip)]
    pub root_policy: Option<Box<RemoteCacheEnvConfig>>,
}

impl<'de> Deserialize<'de> for RemoteCacheEnvConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        RemoteCacheEnvPatch::deserialize(deserializer).map(|patch| patch.into_config().0)
    }
}

/// `cert` configuration block in `lpm.json`.
#[derive(Debug, Clone, Default, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(deny_unknown_fields)]
pub struct CertBlock {
    /// Additional DNS subtrees the project-scoped intermediate may permit.
    /// Each entry must be a bare multi-label hostname. Wildcards, leading dots,
    /// and non-local TLDs are rejected at parse time.
    #[serde(default, rename = "extraPermittedDns")]
    pub extra_permitted_dns: Vec<String>,

    /// Permit non-local TLDs (e.g. `staging.example.com`) in
    /// `extraPermittedDns`. Off by default — public-internet hostnames widen
    /// the CA's authority and require explicit opt-in.
    #[serde(default, rename = "allowPublicDns")]
    pub allow_public_dns: bool,
}

impl<'de> Deserialize<'de> for CertBlock {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &["extraPermittedDns", "allowPublicDns"];

        struct CertVisitor;

        impl<'de> Visitor<'de> for CertVisitor {
            type Value = CertBlock;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a cert configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut config = CertBlock::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "extraPermittedDns" => config.extra_permitted_dns = access.next_value()?,
                        "allowPublicDns" => config.allow_public_dns = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(
                                lpm_common::error::format_unknown_key_serde_error(other, KNOWN),
                            ));
                        }
                    }
                }
                Ok(config)
            }
        }

        deserializer.deserialize_map(CertVisitor)
    }
}

/// Tunnel configuration in `lpm.json`.
#[derive(Debug, Clone, Default, schemars::JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct TunnelConfig {
    /// Full tunnel domain (e.g., "acme-api.lpm.llc"). Setting it enables the
    /// tunnel for `lpm dev`. With `lpm dev --tunnel` and no domain, a Pro
    /// account uses its account URL, `<username>-<code>.lpm.fyi`;
    /// organization tunnels need one of the organization's claimed domains.
    #[serde(default)]
    pub domain: Option<String>,
}

impl<'de> Deserialize<'de> for TunnelConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &["domain"];

        struct TunnelVisitor;

        impl<'de> Visitor<'de> for TunnelVisitor {
            type Value = TunnelConfig;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a tunnel configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut config = TunnelConfig::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "domain" => config.domain = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(
                                lpm_common::error::format_unknown_key_serde_error(other, KNOWN),
                            ));
                        }
                    }
                }
                Ok(config)
            }
        }

        deserializer.deserialize_map(TunnelVisitor)
    }
}

/// Dev reverse-proxy configuration in `lpm.json`.
#[derive(Debug, Clone, Default, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(deny_unknown_fields)]
pub struct ProxyConfig {
    /// Top-level host routed by the local dev proxy.
    #[serde(default)]
    pub host: Option<String>,

    /// Listen port for the HTTPS proxy. Defaults to 443.
    #[serde(default)]
    pub port: Option<u16>,

    /// Also listen on :80 and redirect to HTTPS. Defaults to true.
    #[serde(default, rename = "httpRedirect")]
    pub http_redirect: Option<bool>,
}

impl<'de> Deserialize<'de> for ProxyConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &["host", "port", "httpRedirect"];

        struct ProxyVisitor;

        impl<'de> Visitor<'de> for ProxyVisitor {
            type Value = ProxyConfig;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a proxy configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut config = ProxyConfig::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "host" => config.host = access.next_value()?,
                        "port" => config.port = access.next_value()?,
                        "httpRedirect" => config.http_redirect = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(
                                lpm_common::error::format_unknown_key_serde_error(other, KNOWN),
                            ));
                        }
                    }
                }
                Ok(config)
            }
        }

        deserializer.deserialize_map(ProxyVisitor)
    }
}

/// Publish configuration in `lpm.json`.
///
/// Controls which registries `lpm publish` targets and per-registry settings.
/// CLI flags (`--npm`, `--lpm`) override these values.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct PublishConfig {
    /// Target registries. e.g., `["lpm", "npm"]`.
    /// If absent, defaults to `["lpm"]` (backward compatible).
    #[serde(default = "default_publish_registries")]
    pub registries: Vec<String>,

    /// LPM registry publish settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lpm: Option<LpmPublishConfig>,

    /// npm-specific publish settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub npm: Option<NpmPublishConfig>,

    /// GitHub Packages publish settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<GithubPublishConfig>,

    /// GitLab Packages publish settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gitlab: Option<GitlabPublishConfig>,
}

impl<'de> Deserialize<'de> for PublishConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &["registries", "lpm", "npm", "github", "gitlab"];

        struct PublishVisitor;

        impl<'de> Visitor<'de> for PublishVisitor {
            type Value = PublishConfig;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a publish configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut config = PublishConfig::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "registries" => config.registries = access.next_value()?,
                        "lpm" => config.lpm = access.next_value()?,
                        "npm" => config.npm = access.next_value()?,
                        "github" => config.github = access.next_value()?,
                        "gitlab" => config.gitlab = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(
                                lpm_common::error::format_unknown_key_serde_error(other, KNOWN),
                            ));
                        }
                    }
                }
                Ok(config)
            }
        }

        deserializer.deserialize_map(PublishVisitor)
    }
}

fn default_publish_registries() -> Vec<String> {
    vec!["lpm".to_string()]
}

impl Default for PublishConfig {
    fn default() -> Self {
        Self {
            registries: default_publish_registries(),
            lpm: None,
            npm: None,
            github: None,
            gitlab: None,
        }
    }
}

/// LPM registry publish configuration in `lpm.json`.
#[derive(Debug, Clone, Default, Serialize, schemars::JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct LpmPublishConfig {
    /// Override package name for LPM (must be `@lpm.dev/owner.pkg` format).
    #[serde(default)]
    pub name: Option<String>,
}

impl<'de> Deserialize<'de> for LpmPublishConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &["name"];

        struct LpmPublishVisitor;

        impl<'de> Visitor<'de> for LpmPublishVisitor {
            type Value = LpmPublishConfig;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an lpm publish configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut config = LpmPublishConfig::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "name" => config.name = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(
                                lpm_common::error::format_unknown_key_serde_error(other, KNOWN),
                            ));
                        }
                    }
                }
                Ok(config)
            }
        }

        deserializer.deserialize_map(LpmPublishVisitor)
    }
}

/// npm-specific publish configuration in `lpm.json`.
#[derive(Debug, Clone, Default, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(deny_unknown_fields)]
pub struct NpmPublishConfig {
    /// Override package name for npm (e.g., `"@scope/pkg"`).
    /// Required if the package.json name starts with `@lpm.dev/`.
    #[serde(default)]
    pub name: Option<String>,

    /// Access level: `"public"` or `"restricted"`.
    /// Unset, `package.json > publishConfig.access` applies, and without
    /// that the registry decides: an existing package keeps its access.
    #[serde(default)]
    pub access: Option<String>,

    /// dist-tag for the published version. Unset,
    /// `package.json > publishConfig.tag` applies, then `"latest"`.
    #[serde(default)]
    pub tag: Option<String>,

    /// Custom npm registry URL. Unset, `package.json > publishConfig`
    /// applies, then `https://registry.npmjs.org`.
    #[serde(default)]
    pub registry: Option<String>,

    /// Prompt for OTP before the first publish attempt (saves a round-trip).
    #[serde(default)]
    pub otp_required: Option<bool>,

    /// Which settings above came from `package.json > publishConfig`.
    #[serde(skip)]
    #[schemars(skip)]
    pub from_publish_config: PublishConfigFields,
}

impl<'de> Deserialize<'de> for NpmPublishConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &["name", "access", "tag", "registry", "otpRequired"];

        struct NpmPublishVisitor;

        impl<'de> Visitor<'de> for NpmPublishVisitor {
            type Value = NpmPublishConfig;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an npm publish configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut config = NpmPublishConfig::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "name" => config.name = access.next_value()?,
                        "access" => config.access = access.next_value()?,
                        "tag" => config.tag = access.next_value()?,
                        "registry" => config.registry = access.next_value()?,
                        "otpRequired" => config.otp_required = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(
                                lpm_common::error::format_unknown_key_serde_error(other, KNOWN),
                            ));
                        }
                    }
                }
                Ok(config)
            }
        }

        deserializer.deserialize_map(NpmPublishVisitor)
    }
}

/// The npm publish settings `package.json > publishConfig` supplied, for
/// errors that name where a value is set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublishConfigFields {
    pub access: bool,
    pub tag: bool,
    pub registry: PublishConfigRegistry,
}

/// Which field of `publishConfig` a registry came from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PublishConfigRegistry {
    #[default]
    None,
    Default,
    /// The field for the package's scope, such as `@acme`.
    ForScope(String),
}

/// GitHub Packages publish configuration in `lpm.json`.
#[derive(Debug, Clone, Default, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(deny_unknown_fields)]
pub struct GithubPublishConfig {
    /// Override package name for GitHub Packages (must be scoped: `@owner/pkg`).
    #[serde(default)]
    pub name: Option<String>,

    /// Access level: `"public"` or `"restricted"`.
    #[serde(default)]
    pub access: Option<String>,
}

impl<'de> Deserialize<'de> for GithubPublishConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &["name", "access"];

        struct GithubPublishVisitor;

        impl<'de> Visitor<'de> for GithubPublishVisitor {
            type Value = GithubPublishConfig;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a github publish configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut config = GithubPublishConfig::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "name" => config.name = access.next_value()?,
                        "access" => config.access = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(
                                lpm_common::error::format_unknown_key_serde_error(other, KNOWN),
                            ));
                        }
                    }
                }
                Ok(config)
            }
        }

        deserializer.deserialize_map(GithubPublishVisitor)
    }
}

/// GitLab Packages publish configuration in `lpm.json`.
#[derive(Debug, Clone, Default, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
#[schemars(deny_unknown_fields)]
pub struct GitlabPublishConfig {
    /// Override package name for GitLab Packages.
    #[serde(default)]
    pub name: Option<String>,

    /// Access level: `"public"` or `"restricted"`.
    #[serde(default)]
    pub access: Option<String>,

    /// GitLab project ID (required for GitLab npm registry URL).
    pub project_id: Option<String>,

    /// GitLab instance URL (default: `https://gitlab.com`).
    #[serde(default)]
    pub registry: Option<String>,
}

impl<'de> Deserialize<'de> for GitlabPublishConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &["name", "access", "projectId", "registry"];

        struct GitlabPublishVisitor;

        impl<'de> Visitor<'de> for GitlabPublishVisitor {
            type Value = GitlabPublishConfig;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a gitlab publish configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut config = GitlabPublishConfig::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "name" => config.name = access.next_value()?,
                        "access" => config.access = access.next_value()?,
                        "projectId" => config.project_id = access.next_value()?,
                        "registry" => config.registry = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(
                                lpm_common::error::format_unknown_key_serde_error(other, KNOWN),
                            ));
                        }
                    }
                }
                Ok(config)
            }
        }

        deserializer.deserialize_map(GitlabPublishVisitor)
    }
}

/// Configuration for a dev service in `lpm.json`.
#[derive(Debug, Clone, schemars::JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Shell command to run.
    #[schemars(regex(pattern = r"\S"))]
    pub command: String,

    /// Port this service listens on; omitted host-only services get a stable auto-assigned port.
    #[serde(default)]
    #[schemars(range(min = 1, max = 65535))]
    pub port: Option<u16>,

    /// Services that must be ready before this one starts.
    #[serde(default, rename = "dependsOn")]
    pub depends_on: Vec<String>,

    /// TCP port to check for readiness (defaults to `port` if set).
    #[serde(default, rename = "readyPort")]
    #[schemars(range(min = 1, max = 65535))]
    pub ready_port: Option<u16>,

    /// HTTP URL to poll for readiness (2xx = ready).
    #[serde(default, rename = "readyUrl")]
    pub ready_url: Option<String>,

    /// Seconds to wait for readiness (default: 30).
    #[serde(default = "default_ready_timeout", rename = "readyTimeout")]
    #[schemars(range(min = 1, max = 3600))]
    pub ready_timeout: u64,

    /// Extra environment variables for this service.
    #[serde(default)]
    pub env: HashMap<String, String>,

    /// Auto-restart on crash with exponential backoff.
    #[serde(default)]
    pub restart: bool,

    /// This is the primary service (receives --https/--tunnel/--network).
    #[serde(default)]
    pub primary: bool,

    /// Friendly local hostname routed to this service by the dev proxy.
    #[serde(default)]
    pub host: Option<String>,

    /// Working directory relative to project root.
    #[serde(default)]
    pub cwd: Option<String>,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            command: String::new(),
            port: None,
            depends_on: Vec::new(),
            ready_port: None,
            ready_url: None,
            ready_timeout: default_ready_timeout(),
            env: HashMap::new(),
            restart: false,
            primary: false,
            host: None,
            cwd: None,
        }
    }
}

fn default_ready_timeout() -> u64 {
    30
}

impl ServiceConfig {
    /// Get the port to use for readiness checking.
    /// Priority: readyPort > port > None
    pub fn effective_ready_port(&self) -> Option<u16> {
        self.ready_port.or(self.port)
    }
}

/// Configuration for a single task in `lpm.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, schemars::JsonSchema)]
#[schemars(deny_unknown_fields)]
pub struct TaskConfig {
    /// Command to run (overrides package.json scripts).
    #[serde(default)]
    pub command: Option<String>,

    /// Task dependencies. `"build"` = same package, `"^build"` = upstream workspace deps.
    #[serde(default, rename = "dependsOn")]
    pub depends_on: Vec<String>,

    /// Enable local task caching for this task.
    #[serde(default)]
    pub cache: bool,

    /// Output file globs to cache (e.g., `["dist/**"]`). Required for caching.
    #[serde(default)]
    pub outputs: Vec<String>,

    /// Input globs that invalidate cache. An empty list covers every file of
    /// the package that Git doesn't ignore, and everything in its source
    /// folders (such as `src` and `lib`), except its tasks' outputs.
    #[serde(default)]
    pub inputs: Vec<String>,

    /// Env mode for this task (e.g., `"development"` → loads `.env.development`).
    #[serde(default)]
    pub env: Option<String>,

    /// Inherited variable names that affect cached output. Omit to hash all inherited values.
    /// An empty list ignores inherited values. Project-loaded env values always remain inputs.
    #[serde(default, rename = "cacheEnv")]
    pub cache_env: Option<Vec<String>>,

    /// Vault variable names this task receives. Omit to pass every Vault value.
    /// When set, undeclared Vault keys are stripped from the child environment,
    /// the cache fingerprint, and `lpm-vault-values`. An empty list strips all
    /// Vault values.
    #[serde(default, rename = "vaultEnv")]
    pub vault_env: Option<Vec<String>>,

    /// Share cache entries with checkouts of the project at other paths, and across the
    /// directories a command runs from. Defaults to `true`. Set `false` for a task whose outputs
    /// embed the absolute project path.
    #[serde(default, rename = "cachePortable")]
    #[schemars(with = "bool", extend("default" = true))]
    pub cache_portable: Option<bool>,

    /// True when `depends_on` was inherited from the workspace root rather than
    /// explicitly declared in this member's `lpm.json`.
    #[serde(skip)]
    #[schemars(skip)]
    pub inherited_depends_on: bool,
}

/// Tracks which fields of a [`TaskConfig`] were explicitly present in JSON
/// so workspace-member overrides can distinguish an explicit `false` or `[]`
/// from an omitted field that should inherit the workspace-root default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TaskConfigFieldsSet {
    pub command: bool,
    pub depends_on: bool,
    pub cache: bool,
    pub outputs: bool,
    pub inputs: bool,
    pub env: bool,
    pub cache_env: bool,
    pub vault_env: bool,
    pub cache_portable: bool,
}

impl TaskConfig {
    /// Canonical JSON representation of the effective task configuration for
    /// per-task cache key derivation.
    pub fn canonical_cache_identity_json(&self) -> String {
        fn sorted_unique(items: &[String]) -> Vec<&str> {
            let mut sorted: Vec<&str> = items.iter().map(String::as_str).collect();
            sorted.sort_unstable();
            sorted.dedup();
            sorted
        }

        let cache_env = self.cache_env.as_deref().map(sorted_unique);
        let vault_env = self.vault_env.as_deref().map(sorted_unique);
        serde_json::json!({
            "cache": self.cache,
            "cacheEnv": cache_env,
            "cachePortable": self.is_cache_portable(),
            "command": self.command,
            "dependsOn": sorted_unique(&self.depends_on),
            "env": self.env,
            "inputs": sorted_unique(&self.inputs),
            "outputs": sorted_unique(&self.outputs),
            "vaultEnv": vault_env,
        })
        .to_string()
    }

    /// Merge a workspace-root default [`TaskConfig`] with a member's own
    /// override. Member fields present in `member_fields` override root fields
    /// (arrays replace rather than concatenate); `command` is never inherited
    /// from root so member `package.json` scripts remain authoritative.
    pub fn inherit_from_workspace_root(
        root: &Self,
        member: &Self,
        member_fields: TaskConfigFieldsSet,
    ) -> Self {
        Self::inherit_from_workspace_root_with_available(root, member, member_fields, None, true)
    }

    /// Merge a workspace-root default [`TaskConfig`] with a member's override,
    /// filtering inherited local `dependsOn` entries to tasks defined by the
    /// member and avoiding turning a non-runnable member stub into a meta-task.
    pub fn inherit_from_workspace_root_with_available(
        root: &Self,
        member: &Self,
        member_fields: TaskConfigFieldsSet,
        member_defined_tasks: Option<&std::collections::HashSet<&str>>,
        member_can_run_task: bool,
    ) -> Self {
        let (depends_on, inherited_depends_on) = if member_fields.depends_on {
            (member.depends_on.clone(), false)
        } else if !member_can_run_task {
            (Vec::new(), false)
        } else {
            let filtered: Vec<String> = root
                .depends_on
                .iter()
                .filter(|dep| {
                    dep.starts_with('^')
                        || member_defined_tasks.is_none_or(|defined| defined.contains(dep.as_str()))
                })
                .cloned()
                .collect();
            let inherited = !filtered.is_empty();
            (filtered, inherited)
        };

        Self {
            command: member.command.clone(),
            depends_on,
            cache: if member_fields.cache {
                member.cache
            } else {
                root.cache
            },
            outputs: if member_fields.outputs {
                member.outputs.clone()
            } else {
                root.outputs.clone()
            },
            inputs: if member_fields.inputs {
                member.inputs.clone()
            } else {
                root.inputs.clone()
            },
            env: if member_fields.env {
                member.env.clone()
            } else {
                root.env.clone()
            },
            cache_env: if member_fields.cache_env {
                member.cache_env.clone()
            } else {
                root.cache_env.clone()
            },
            vault_env: if member_fields.vault_env {
                member.vault_env.clone()
            } else {
                root.vault_env.clone()
            },
            cache_portable: if member_fields.cache_portable {
                member.cache_portable
            } else {
                root.cache_portable
            },
            inherited_depends_on,
        }
    }

    /// Whether the task's cache key leaves out where the project is checked out.
    #[inline]
    pub fn is_cache_portable(&self) -> bool {
        self.cache_portable.unwrap_or(true)
    }

    /// Whether this task has upstream dependencies (`^` prefix).
    pub fn has_upstream_deps(&self) -> bool {
        self.depends_on.iter().any(|d| d.starts_with('^'))
    }

    /// Get upstream task names (strips `^` prefix).
    ///
    /// Filters out malformed entries: bare `"^"` (empty after strip) and
    /// double-prefixed `"^^build"` (still starts with `^` after strip).
    pub fn upstream_tasks(&self) -> Vec<&str> {
        self.depends_on
            .iter()
            .filter_map(|d| d.strip_prefix('^'))
            .filter(|d| !d.is_empty() && !d.starts_with('^'))
            .collect()
    }

    /// Get same-package task dependencies (no `^` prefix).
    pub fn local_deps(&self) -> Vec<&str> {
        self.depends_on
            .iter()
            .filter(|d| !d.starts_with('^'))
            .map(|d| d.as_str())
            .collect()
    }
}

/// Generate the JSON Schema (Draft 2020-12) for `lpm.json`.
///
/// Auto-derived from the [`LpmJsonConfig`] struct + its nested types
/// via `schemars`. Sets a stable `$id` so editors can recognize the
/// schema by URL even without a `$schema` field on the document.
///
/// Consumed by:
/// - The `lpm schema lpm.json` CLI subcommand for stdout / file
///   emission.
/// - The drift-guard test that diffs the generated bytes against
///   checked-in public copies.
pub fn generate_schema() -> serde_json::Value {
    let mut schema = derived_schema();
    let obj = schema.as_object_mut().expect("schema root is an object");
    obj.insert(
        "$id".to_string(),
        serde_json::Value::String(LPM_JSON_SCHEMA_URL.to_string()),
    );
    obj.insert(
        "title".to_string(),
        serde_json::Value::String("lpm.json".to_string()),
    );
    obj.insert(
        "description".to_string(),
        serde_json::Value::String(
            "Project-level LPM configuration. Sits alongside package.json and \
             provides runtime pinning, env file mapping, task runner config, \
             hosted task cache settings, dev services, local-domain proxy \
             settings, env vault metadata, publish targets, and tunnel/HTTPS settings."
                .to_string(),
        ),
    );
    let extension_pattern = serde_json::json!({ "^x-": {} });
    obj.insert("patternProperties".to_string(), extension_pattern.clone());
    if let Some(defs) = obj
        .get_mut("$defs")
        .and_then(serde_json::Value::as_object_mut)
    {
        for def_name in [
            "TaskConfig",
            "ServiceConfig",
            "StructuredEnvDefinition",
            "RemoteCacheConfig",
            "RemoteCacheEnvConfig",
            "ProxyConfig",
            "TunnelConfig",
            "CheckConfig",
            "CertBlock",
            "PublishConfig",
            "LpmPublishConfig",
            "NpmPublishConfig",
            "GithubPublishConfig",
            "GitlabPublishConfig",
        ] {
            if let Some(def_obj) = defs
                .get_mut(def_name)
                .and_then(serde_json::Value::as_object_mut)
            {
                def_obj.insert("patternProperties".to_string(), extension_pattern.clone());
            }
        }
    }
    serde_json::to_value(&schema).expect("schema serializes to JSON")
}

/// Return unknown object fields using the same generated contract served to editors.
/// Unknown keys are rejected at parse time; callers such as Doctor use this walk to
/// collect every offending path in a single pass.
pub fn unknown_field_paths(document: &serde_json::Value) -> Vec<String> {
    let mut paths = Vec::new();
    collect_unknown_field_paths(
        document,
        &UNKNOWN_FIELD_SCHEMA,
        &UNKNOWN_FIELD_SCHEMA,
        "",
        &mut paths,
    );
    paths.sort_unstable();
    paths.dedup();
    paths
}

fn collect_unknown_field_paths(
    value: &serde_json::Value,
    schema: &serde_json::Value,
    root_schema: &serde_json::Value,
    path: &str,
    paths: &mut Vec<String>,
) {
    let schema = resolve_schema(schema, root_schema);
    let schema = select_shape_schema(value, schema, root_schema);

    if let Some(object) = value.as_object() {
        let properties = schema
            .get("properties")
            .and_then(serde_json::Value::as_object);
        let additional = schema.get("additionalProperties");
        for (key, nested_value) in object {
            if key.starts_with("x-") {
                continue;
            }
            let nested_path = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            if let Some(nested_schema) = properties.and_then(|known| known.get(key)) {
                collect_unknown_field_paths(
                    nested_value,
                    nested_schema,
                    root_schema,
                    &nested_path,
                    paths,
                );
            } else if additional == Some(&serde_json::Value::Bool(false)) {
                paths.push(nested_path);
            } else if let Some(nested_schema) = additional.filter(|value| value.is_object()) {
                collect_unknown_field_paths(
                    nested_value,
                    nested_schema,
                    root_schema,
                    &nested_path,
                    paths,
                );
            }
        }
    } else if let Some(array) = value.as_array()
        && let Some(item_schema) = schema.get("items")
    {
        for (index, nested_value) in array.iter().enumerate() {
            let nested_path = format!("{path}[{index}]");
            collect_unknown_field_paths(
                nested_value,
                item_schema,
                root_schema,
                &nested_path,
                paths,
            );
        }
    }
}

fn resolve_schema<'a>(
    schema: &'a serde_json::Value,
    root_schema: &'a serde_json::Value,
) -> &'a serde_json::Value {
    let Some(reference) = schema.get("$ref").and_then(serde_json::Value::as_str) else {
        return schema;
    };
    let Some(pointer) = reference.strip_prefix('#') else {
        return schema;
    };
    root_schema.pointer(pointer).unwrap_or(schema)
}

fn select_shape_schema<'a>(
    value: &serde_json::Value,
    schema: &'a serde_json::Value,
    root_schema: &'a serde_json::Value,
) -> &'a serde_json::Value {
    for variants_key in ["anyOf", "oneOf"] {
        if let Some(variants) = schema
            .get(variants_key)
            .and_then(serde_json::Value::as_array)
            && let Some(selected) = variants.iter().find(|candidate| {
                schema_accepts_value_shape(value, resolve_schema(candidate, root_schema))
            })
        {
            return resolve_schema(selected, root_schema);
        }
    }
    schema
}

fn schema_accepts_value_shape(value: &serde_json::Value, schema: &serde_json::Value) -> bool {
    let accepts = |kind: &str| match kind {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => false,
    };
    match schema.get("type") {
        Some(serde_json::Value::String(kind)) => accepts(kind),
        Some(serde_json::Value::Array(kinds)) => kinds
            .iter()
            .filter_map(serde_json::Value::as_str)
            .any(accepts),
        _ => schema.get("properties").is_some() && value.is_object(),
    }
}

fn derived_schema() -> schemars::Schema {
    schemars::schema_for!(LpmJsonConfig)
}

static UNKNOWN_FIELD_SCHEMA: LazyLock<serde_json::Value> =
    LazyLock::new(|| serde_json::to_value(derived_schema()).expect("schema serializes to JSON"));

/// Read `lpm.json` from a project directory.
///
/// Returns `None` if the file doesn't exist (not an error).
/// Returns `Err` if the file exists but is malformed.
pub fn read_lpm_json(project_dir: &Path) -> Result<Option<LpmJsonConfig>, String> {
    read_lpm_json_detailed(project_dir).map_err(|error| error.to_string())
}

/// Distinguish env source failures from invalid project configuration.
#[derive(Debug)]
pub enum ConfigReadError {
    Configuration(String),
    UnknownKey {
        path: String,
        key: String,
        did_you_mean: Option<String>,
    },
    InvalidCacheEnv {
        path: String,
        pattern: String,
        message: String,
    },
    Schema {
        error: lpm_env_source::SourceError,
        config: Box<LpmJsonConfig>,
    },
}

impl ConfigReadError {
    pub fn into_lpm_error(self) -> lpm_common::LpmError {
        match self {
            Self::UnknownKey {
                path,
                key,
                did_you_mean,
            } => lpm_common::LpmError::UnknownConfigKey(Box::new(
                lpm_common::error::UnknownConfigKeyError {
                    file: "lpm.json".to_string(),
                    path,
                    key,
                    did_you_mean,
                },
            )),
            Self::InvalidCacheEnv {
                path,
                pattern,
                message,
            } => lpm_common::LpmError::InvalidCacheEnv(Box::new(
                lpm_common::error::InvalidCacheEnvError {
                    path,
                    pattern,
                    message,
                },
            )),
            Self::Configuration(message) => lpm_common::LpmError::Task(message),
            Self::Schema { error, .. } => lpm_common::LpmError::EnvValidation(error.to_string()),
        }
    }
}

impl std::fmt::Display for ConfigReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Configuration(message) => formatter.write_str(message),
            Self::UnknownKey {
                path,
                key,
                did_you_mean,
            } => match did_you_mean {
                Some(suggestion) => write!(
                    formatter,
                    "unknown key `{key}` at `{path}` in lpm.json (did you mean `{suggestion}`?)"
                ),
                None => write!(formatter, "unknown key `{key}` at `{path}` in lpm.json"),
            },
            Self::InvalidCacheEnv { message, .. } => formatter.write_str(message),
            Self::Schema { error, .. } => error.fmt(formatter),
        }
    }
}

impl std::error::Error for ConfigReadError {}

impl From<String> for ConfigReadError {
    fn from(message: String) -> Self {
        Self::Configuration(message)
    }
}

impl From<&str> for ConfigReadError {
    fn from(message: &str) -> Self {
        Self::Configuration(message.to_owned())
    }
}

/// Read `lpm.json` preserving structured [`lpm_common::LpmError`] variants
/// (`UnknownConfigKey`, `InvalidCacheEnv`).
pub fn read_lpm_json_for_task(
    project_dir: &Path,
) -> Result<Option<LpmJsonConfig>, lpm_common::LpmError> {
    read_lpm_json_detailed(project_dir).map_err(ConfigReadError::into_lpm_error)
}

/// Parse one captured document while preserving structured `UnknownConfigKey`
/// and `InvalidCacheEnv` variants for callers that wrap other errors in their
/// own error type.
pub fn parse_lpm_json_in_preserving_typed_errors(
    project_dir: &Path,
    content: &str,
    fallback: impl FnOnce(String) -> lpm_common::LpmError,
) -> Result<LpmJsonConfig, lpm_common::LpmError> {
    parse_lpm_json_in_detailed(project_dir, content).map_err(|error| match error {
        ConfigReadError::UnknownKey { .. } | ConfigReadError::InvalidCacheEnv { .. } => {
            error.into_lpm_error()
        }
        other => fallback(other.to_string()),
    })
}

/// Read `lpm.json` preserving structured `UnknownConfigKey` and `InvalidCacheEnv`
/// variants while letting callers wrap other read/schema errors in their own error type.
pub fn read_lpm_json_preserving_typed_errors(
    project_dir: &Path,
    fallback: impl FnOnce(String) -> lpm_common::LpmError,
) -> Result<Option<LpmJsonConfig>, lpm_common::LpmError> {
    read_lpm_json_detailed(project_dir).map_err(|error| match error {
        ConfigReadError::UnknownKey { .. } | ConfigReadError::InvalidCacheEnv { .. } => {
            error.into_lpm_error()
        }
        other => fallback(other.to_string()),
    })
}

pub fn read_lpm_json_for_remote_cache_status(
    project_dir: &Path,
) -> Result<Option<LpmJsonConfig>, lpm_common::LpmError> {
    let member_config = read_lpm_json_for_task(project_dir)?;
    let Ok(Some(location)) = lpm_workspace::find_workspace_location(project_dir) else {
        return Ok(member_config);
    };
    if lpm_workspace::is_same_directory(&location.root, project_dir)
        || location.undeclared_project.is_some()
        || !location
            .member
            .is_some_and(|member_dir| lpm_workspace::is_same_directory(member_dir, project_dir))
    {
        return Ok(member_config);
    }
    let Some(root_config) = read_lpm_json_for_task(&location.root)? else {
        return Ok(member_config);
    };
    Ok(inherit_workspace_root_tasks(
        &location.root,
        &root_config,
        member_config,
        &HashMap::new(),
    ))
}

fn format_unknown_key_de_error(unknown: &str, known: &[&'static str]) -> String {
    lpm_common::error::format_unknown_key_serde_error(unknown, known)
}

fn parse_unknown_key_de_error(parent_path: &str, error_text: &str) -> Option<ConfigReadError> {
    let (key, did_you_mean) = lpm_common::error::parse_unknown_key_serde_error(error_text)?;
    let path = if parent_path.is_empty() || parent_path == "." {
        key.clone()
    } else {
        format!("{parent_path}.{key}")
    };
    Some(ConfigReadError::UnknownKey {
        path,
        key,
        did_you_mean,
    })
}

struct UniqueServices(HashMap<String, ServiceConfig>);

impl<'de> Deserialize<'de> for UniqueServices {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_unique_services(deserializer).map(Self)
    }
}

impl<'de> Deserialize<'de> for LpmJsonConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &[
            "$schema",
            "vault",
            "name",
            "vaultSync",
            "runtime",
            "env",
            "tasks",
            "remoteCache",
            "tools",
            "check",
            "services",
            "proxy",
            "https",
            "tunnel",
            "publish",
            "envSchema",
            "brokerSuggestions",
            "brokerRequests",
            "environments",
            "cert",
        ];

        struct ConfigVisitor;

        impl<'de> Visitor<'de> for ConfigVisitor {
            type Value = LpmJsonConfig;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an lpm.json configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut config = LpmJsonConfig::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "$schema" => config.schema = access.next_value()?,
                        "vault" => config.vault = access.next_value()?,
                        "name" => config.name = access.next_value()?,
                        "vaultSync" => config.vault_sync = access.next_value()?,
                        "runtime" => config.runtime = access.next_value()?,
                        "env" => config.env = access.next_value()?,
                        "tasks" => config.tasks = access.next_value()?,
                        "remoteCache" => {
                            let patch: Option<RemoteCachePatch> = access.next_value()?;
                            if let Some(patch) = patch {
                                let (remote, fields_set) = patch.into_config();
                                config.remote_cache = Some(remote);
                                config.remote_cache_fields_set = fields_set;
                            } else {
                                config.remote_cache = None;
                                config.remote_cache_fields_set = RemoteCacheFieldsSet::default();
                            }
                        }
                        "tools" => config.tools = access.next_value()?,
                        "check" => config.check = access.next_value()?,
                        "services" => {
                            let unique: UniqueServices = access.next_value()?;
                            config.services = unique.0;
                        }
                        "proxy" => config.proxy = access.next_value()?,
                        "https" => config.https = access.next_value()?,
                        "tunnel" => config.tunnel = access.next_value()?,
                        "publish" => config.publish = access.next_value()?,
                        "envSchema" => config.env_schema_source = access.next_value()?,
                        "brokerSuggestions" => config.broker_suggestions = access.next_value()?,
                        "brokerRequests" => config.broker_requests = access.next_value()?,
                        "environments" => config.environments = access.next_value()?,
                        "cert" => config.cert = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(format_unknown_key_de_error(
                                other, KNOWN,
                            )));
                        }
                    }
                }
                Ok(config)
            }
        }

        deserializer.deserialize_map(ConfigVisitor)
    }
}

impl<'de> Deserialize<'de> for TaskConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &[
            "command",
            "dependsOn",
            "cache",
            "outputs",
            "inputs",
            "env",
            "cacheEnv",
            "vaultEnv",
            "cachePortable",
        ];

        struct TaskVisitor;

        impl<'de> Visitor<'de> for TaskVisitor {
            type Value = TaskConfig;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a task configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut task = TaskConfig::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "command" => task.command = access.next_value()?,
                        "dependsOn" => task.depends_on = access.next_value()?,
                        "cache" => task.cache = access.next_value()?,
                        "outputs" => task.outputs = access.next_value()?,
                        "inputs" => task.inputs = access.next_value()?,
                        "env" => task.env = access.next_value()?,
                        "cacheEnv" => task.cache_env = access.next_value()?,
                        "vaultEnv" => task.vault_env = access.next_value()?,
                        "cachePortable" => task.cache_portable = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(format_unknown_key_de_error(
                                other, KNOWN,
                            )));
                        }
                    }
                }
                Ok(task)
            }
        }

        deserializer.deserialize_map(TaskVisitor)
    }
}

impl<'de> Deserialize<'de> for ServiceConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const KNOWN: &[&str] = &[
            "command",
            "port",
            "dependsOn",
            "readyPort",
            "readyUrl",
            "readyTimeout",
            "env",
            "restart",
            "primary",
            "host",
            "cwd",
        ];

        struct ServiceVisitor;

        impl<'de> Visitor<'de> for ServiceVisitor {
            type Value = ServiceConfig;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a service configuration object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut command: Option<String> = None;
                let mut service = ServiceConfig::default();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = access.next_key::<String>()? {
                    if key.starts_with("x-") {
                        let _: serde::de::IgnoredAny = access.next_value()?;
                        continue;
                    }
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "command" => command = Some(access.next_value()?),
                        "port" => service.port = access.next_value()?,
                        "dependsOn" => service.depends_on = access.next_value()?,
                        "readyPort" => service.ready_port = access.next_value()?,
                        "readyUrl" => service.ready_url = access.next_value()?,
                        "readyTimeout" => service.ready_timeout = access.next_value()?,
                        "env" => service.env = access.next_value()?,
                        "restart" => service.restart = access.next_value()?,
                        "primary" => service.primary = access.next_value()?,
                        "host" => service.host = access.next_value()?,
                        "cwd" => service.cwd = access.next_value()?,
                        other => {
                            return Err(serde::de::Error::custom(format_unknown_key_de_error(
                                other, KNOWN,
                            )));
                        }
                    }
                }
                service.command =
                    command.ok_or_else(|| serde::de::Error::missing_field("command"))?;
                Ok(service)
            }
        }

        deserializer.deserialize_map(ServiceVisitor)
    }
}

/// Read one configuration snapshot while retaining typed env source errors.
pub fn read_lpm_json_detailed(
    project_dir: &Path,
) -> Result<Option<LpmJsonConfig>, ConfigReadError> {
    let path = project_dir.join("lpm.json");
    let content = match read_text_file_capped(&path, CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(content) => content,
        Err(BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => return Err(format!("failed to read lpm.json: {error}").into()),
    };
    parse_lpm_json_inner(&content, Some(project_dir), None).map(Some)
}

/// Parse and validate an `lpm.json` document that was read by the caller.
pub fn parse_lpm_json(content: &str) -> Result<LpmJsonConfig, String> {
    parse_lpm_json_inner(content, None, None).map_err(|error| error.to_string())
}

/// Resolve authored imports relative to this project using the caller's immutable bytes.
pub fn parse_lpm_json_in(project_dir: &Path, content: &str) -> Result<LpmJsonConfig, String> {
    parse_lpm_json_in_detailed(project_dir, content).map_err(|error| error.to_string())
}

/// Deserialize and validate an already-parsed `serde_json::Value` for `lpm.json`
/// without re-parsing the raw JSON text.
pub fn parse_lpm_json_from_value_in(
    project_dir: &Path,
    content: &str,
    value: &serde_json::Value,
) -> Result<LpmJsonConfig, String> {
    let config: LpmJsonConfig = serde_path_to_error::deserialize(value).map_err(|failure| {
        let path = failure.path().to_string();
        let error = failure.inner();
        if let Some(unknown) = parse_unknown_key_de_error(&path, &error.to_string()) {
            return unknown.to_string();
        }
        if path == "envSchema" || path.starts_with("envSchema.") {
            if let Some(message) = unknown_env_schema_field_in_value(value)
                .map(|unknown| lpm_env_source::unknown_field_error("lpm.json", &unknown).to_string())
            {
                return message;
            }
            let safe_path: String = path.chars().flat_map(char::escape_default).collect();
            return format!(
                "invalid lpm.json data at {safe_path} (line {}, column {}): check envSchema field names and value types",
                error.line(),
                error.column()
            );
        }
        match error.classify() {
            serde_json::error::Category::Syntax | serde_json::error::Category::Eof => {
                format!("failed to parse lpm.json: {error}")
            }
            serde_json::error::Category::Data => format!("invalid lpm.json data: {error}"),
            serde_json::error::Category::Io => format!("failed to read lpm.json: {error}"),
        }
    })?;
    finalize_parsed_lpm_json(config, content, Some(project_dir), None)
        .map_err(|error| error.to_string())
}

/// Parse one captured document while retaining source diagnostics and project settings.
pub fn parse_lpm_json_in_detailed(
    project_dir: &Path,
    content: &str,
) -> Result<LpmJsonConfig, ConfigReadError> {
    parse_lpm_json_inner(content, Some(project_dir), None)
}

/// Check only declarations and source freshness, without loading environment values.
pub fn resolve_schema_definition(
    project_dir: &Path,
) -> Result<lpm_env_source::ResolvedSchema, lpm_env_source::SourceError> {
    use lpm_env_source::SourceError;
    #[derive(Deserialize)]
    struct Projection {
        #[serde(rename = "envSchema")]
        schema: Option<lpm_env::EnvSchemaDefinition>,
    }
    let path = project_dir.join("lpm.json");
    let content = read_text_file_capped(&path, CONFIG_FILE_SIZE_CAP_BYTES)
        .map_err(|_| SourceError::new("env.root_unreadable", "read", "lpm.json", "/envSchema"))?;
    let projection: Projection = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
        .map_err(|_| {
            unknown_env_schema_field_in(&content).map_or_else(
                || SourceError::new("env.invalid_definition", "parse", "lpm.json", "/envSchema"),
                |unknown| lpm_env_source::unknown_field_error("lpm.json", &unknown),
            )
        })?;
    let definition = projection.schema.ok_or_else(|| {
        SourceError::new("env.schema_missing", "definition", "lpm.json", "/envSchema")
    })?;
    let resolved = lpm_env_source::resolve_schema(project_dir, content.as_bytes(), definition)?;
    let current = read_text_file_capped(&path, CONFIG_FILE_SIZE_CAP_BYTES).map_err(|_| {
        SourceError::new("env.source_changed", "freshness", "lpm.json", "/envSchema")
    })?;
    if !resolved.matches_root_content(current.as_bytes()) {
        return Err(SourceError::new(
            "env.source_changed",
            "freshness",
            "lpm.json",
            "/envSchema",
        ));
    }
    resolved.verify_dependencies()?;
    Ok(resolved)
}

/// Resolve through a root already opened by the caller's transaction.
pub fn parse_lpm_json_with_root(
    root: std::sync::Arc<cap_std::fs::Dir>,
    content: &str,
) -> Result<LpmJsonConfig, String> {
    parse_lpm_json_inner(content, None, Some(root)).map_err(|error| error.to_string())
}

fn unknown_env_schema_field_in_value(value: &serde_json::Value) -> Option<lpm_env::UnknownField> {
    let schema = serde_json::to_vec(value.get("envSchema")?).ok()?;
    lpm_env::first_unknown_definition_field(&schema)
}

/// The first field of `envSchema` this version doesn't know, read again only
/// after the typed parse failed.
fn unknown_env_schema_field_in(content: &str) -> Option<lpm_env::UnknownField> {
    let value: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(content)).ok()?;
    unknown_env_schema_field_in_value(&value)
}

fn unknown_env_schema_field(content: &str) -> Option<String> {
    unknown_env_schema_field_in(content)
        .map(|unknown| lpm_env_source::unknown_field_error("lpm.json", &unknown).to_string())
}

fn parse_lpm_json_inner(
    content: &str,
    project_dir: Option<&Path>,
    root: Option<std::sync::Arc<cap_std::fs::Dir>>,
) -> Result<LpmJsonConfig, ConfigReadError> {
    let mut deserializer =
        serde_json::Deserializer::from_str(lpm_common::strip_utf8_bom_str(content));
    let config: LpmJsonConfig = serde_path_to_error::deserialize(&mut deserializer)
        .map_err(|failure| {
            let path = failure.path().to_string();
            let error = failure.inner();
            if let Some(unknown) = parse_unknown_key_de_error(&path, &error.to_string()) {
                return unknown;
            }
            if path == "envSchema" || path.starts_with("envSchema.") {
                if let Some(message) = unknown_env_schema_field(content) {
                    return ConfigReadError::Configuration(message);
                }
                let safe_path: String = path.chars().flat_map(char::escape_default).collect();
                return ConfigReadError::Configuration(format!("invalid lpm.json data at {safe_path} (line {}, column {}): check envSchema field names and value types", error.line(), error.column()));
            }
            ConfigReadError::Configuration(match error.classify() {
                serde_json::error::Category::Syntax | serde_json::error::Category::Eof => format!("failed to parse lpm.json: {error}"),
                serde_json::error::Category::Data => format!("invalid lpm.json data: {error}"),
                serde_json::error::Category::Io => format!("failed to read lpm.json: {error}"),
            })
        })?;
    deserializer
        .end()
        .map_err(|error| format!("failed to parse lpm.json: {error}"))?;

    finalize_parsed_lpm_json(config, content, project_dir, root)
}

fn merge_workspace_root_remote_cache(
    root_remote: &RemoteCacheConfig,
    member_remote: Option<RemoteCacheConfig>,
    member_fields_set: RemoteCacheFieldsSet,
) -> RemoteCacheConfig {
    let Some(mut member) = member_remote else {
        return root_remote.clone();
    };
    if !member_fields_set.enabled {
        member.enabled = root_remote.enabled;
    }
    if !member_fields_set.provider {
        member.provider = root_remote.provider;
    }
    // Root security controls are monotonic: members cannot relax readOnly,
    // required signatures, allowSecrets, or upload exclusions set at the
    // workspace root, and member env.include cannot unblock what root blocks.
    member.read_only = root_remote.read_only || member.read_only;
    member.signature = root_remote.signature || member.signature;
    member.env.allow_secrets = if member_fields_set.env_allow_secrets {
        root_remote.env.allow_secrets && member.env.allow_secrets
    } else {
        root_remote.env.allow_secrets
    };
    if !member_fields_set.env_include {
        member.env.include = root_remote.env.include.clone();
    }
    for pattern in &root_remote.env.exclude {
        if !member.env.exclude.contains(pattern) {
            member.env.exclude.push(pattern.clone());
        }
    }
    member.env.root_policy = Some(Box::new(root_remote.env.clone()));
    if member.team.is_none() {
        member.team = root_remote.team.clone();
    }
    if member.url.is_none() {
        member.url = root_remote.url.clone();
    }
    if member.max_artifact_mib.is_none() {
        member.max_artifact_mib = root_remote.max_artifact_mib;
    }
    member
}

/// Merge workspace-root `lpm.json > tasks` and `remoteCache` defaults into a
/// workspace member's config.
///
/// A root task applies to the member only when the member defines a matching
/// script in its `package.json` or explicitly declares the task in its own
/// `lpm.json`. Member fields override root fields per-field (arrays replace
/// rather than concatenate), and root `command` is never inherited so member
/// `package.json` scripts are never silently replaced.
pub fn inherit_workspace_root_tasks(
    root_dir: &Path,
    root_config: &LpmJsonConfig,
    member_config: Option<LpmJsonConfig>,
    member_scripts: &HashMap<String, String>,
) -> Option<LpmJsonConfig> {
    if root_config.tasks.is_empty() && root_config.remote_cache.is_none() {
        return member_config;
    }

    let has_inheritable_task = root_config.tasks.keys().any(|name| {
        member_scripts.contains_key(name)
            || member_config
                .as_ref()
                .is_some_and(|cfg| cfg.tasks.contains_key(name))
    });
    if !has_inheritable_task && root_config.remote_cache.is_none() {
        return member_config;
    }

    let mut effective = member_config.unwrap_or_default();
    effective.inherited_from_workspace_root = Some(root_dir.to_path_buf());
    effective.inherited_root_content_digest = root_config.root_content_digest;

    if let Some(root_remote) = &root_config.remote_cache {
        let member_fields_set = effective.remote_cache_fields_set;
        effective.remote_cache = Some(merge_workspace_root_remote_cache(
            root_remote,
            effective.remote_cache.take(),
            member_fields_set,
        ));
    }

    let mut member_defined: std::collections::HashSet<String> =
        member_scripts.keys().cloned().collect();
    for (name, task) in &effective.tasks {
        if task.command.is_some() || !task.depends_on.is_empty() {
            member_defined.insert(name.clone());
        }
    }
    let member_defined_refs: std::collections::HashSet<&str> =
        member_defined.iter().map(String::as_str).collect();

    for (task_name, root_task) in &root_config.tasks {
        if let Some(member_task) = effective.tasks.get(task_name).cloned() {
            let fields_set = effective
                .task_fields_set
                .get(task_name)
                .copied()
                .unwrap_or_default();
            let member_can_run_task = member_scripts.contains_key(task_name)
                || member_task.command.is_some()
                || !member_task.depends_on.is_empty();
            let merged = TaskConfig::inherit_from_workspace_root_with_available(
                root_task,
                &member_task,
                fields_set,
                Some(&member_defined_refs),
                member_can_run_task,
            );
            effective.tasks.insert(task_name.clone(), merged);
        } else if member_scripts.contains_key(task_name) {
            let inherited = TaskConfig::inherit_from_workspace_root_with_available(
                root_task,
                &TaskConfig::default(),
                TaskConfigFieldsSet::default(),
                Some(&member_defined_refs),
                true,
            );
            effective.tasks.insert(task_name.clone(), inherited);
        }
    }
    Some(effective)
}

fn extract_task_fields_set(content: &str) -> HashMap<String, TaskConfigFieldsSet> {
    #[derive(Deserialize)]
    struct TasksPresenceOnly {
        #[serde(default)]
        tasks: HashMap<String, serde_json::Value>,
    }

    let Ok(parsed) =
        serde_json::from_str::<TasksPresenceOnly>(lpm_common::strip_utf8_bom_str(content))
    else {
        return HashMap::new();
    };
    parsed
        .tasks
        .into_iter()
        .filter_map(|(name, value)| {
            let fields = value.as_object()?;
            let set = TaskConfigFieldsSet {
                command: fields.contains_key("command"),
                depends_on: fields.contains_key("dependsOn"),
                cache: fields.contains_key("cache"),
                outputs: fields.contains_key("outputs"),
                inputs: fields.contains_key("inputs"),
                env: fields.contains_key("env"),
                cache_env: fields.contains_key("cacheEnv"),
                vault_env: fields.contains_key("vaultEnv"),
                cache_portable: fields.contains_key("cachePortable"),
            };
            Some((name, set))
        })
        .collect()
}

fn finalize_parsed_lpm_json(
    mut config: LpmJsonConfig,
    content: &str,
    project_dir: Option<&Path>,
    root: Option<std::sync::Arc<cap_std::fs::Dir>>,
) -> Result<LpmJsonConfig, ConfigReadError> {
    use sha2::Digest as _;
    config.root_content_digest = Some(sha2::Sha256::digest(content.as_bytes()).into());
    if !config.tasks.is_empty() {
        config.task_fields_set = extract_task_fields_set(content);
    }
    validate_task_cache_globs(&config)?;
    validate_task_cache_env(&config)?;

    if let Some(vault_id) = config.vault.as_deref()
        && !lpm_vault::vault_id::is_safe_vault_id(vault_id)
    {
        return Err(format!(
            "invalid lpm.json data: vault id {vault_id:?} contains path-traversal or non-portable characters"
        ).into());
    }

    validated_cert_extra_permitted_dns(&config)?;

    validate_dev_services(&config.services)?;

    validate_and_normalize_local_domain_hosts(&mut config)?;

    validate_broker_suggestions(&config.broker_suggestions)?;

    if let Some(definition) = &config.env_schema_source {
        if project_dir.is_some() || root.is_some() {
            let resolution = match root {
                Some(root) => {
                    lpm_env_source::resolve_schema_in_borrowed(root, content.as_bytes(), definition)
                }
                None => lpm_env_source::resolve_schema_borrowed(
                    project_dir.ok_or("env.source_context")?,
                    content.as_bytes(),
                    definition,
                ),
            };
            let resolved = match resolution {
                Ok(resolved) => resolved,
                Err(error) => {
                    return Err(ConfigReadError::Schema {
                        error,
                        config: Box::new(config),
                    });
                }
            };
            config.env_schema = Some(resolved.schema);
            config.env_schema_resolution = Some(resolved.snapshot);
        } else {
            if definition.requires_resolution() {
                return Err(
                    "env.source_context: composed envSchema requires a project directory".into(),
                );
            }
            config.env_schema = Some(definition.local_schema());
        }
    }
    if config.env_schema_resolution.is_none()
        && let Some(schema) = &config.env_schema
    {
        let errors = lpm_env::validate_schema(schema);
        if !errors.is_empty() {
            return Err(errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n")
                .into());
        }
    }
    validate_schema_service_selectors(&config)?;
    Ok(config)
}

pub(crate) fn validate_schema_service_selectors(config: &LpmJsonConfig) -> Result<(), String> {
    if config.services.is_empty() {
        return Ok(());
    }
    let Some(schema) = &config.env_schema else {
        return Ok(());
    };
    for (key, rule) in &schema.vars {
        let selectors = rule
            .required_in
            .iter()
            .enumerate()
            .map(|(index, selector)| ("requiredIn", index, selector))
            .chain(
                rule.defaults_in
                    .iter()
                    .enumerate()
                    .map(|(index, default)| ("defaultsIn", index, &default.when)),
            );
        for (field, index, selector) in selectors {
            for service in selector.service.iter().flatten() {
                if !config.services.contains_key(service) {
                    return Err(format!(
                        "envSchema.vars.{key}.{field}[{index}].service names unconfigured service {service:?}. Select a name from services"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_dev_services(services: &HashMap<String, ServiceConfig>) -> Result<(), String> {
    if services.len() > MAX_DEV_SERVICES {
        return Err(format!(
            "invalid lpm.json data: services supports at most {MAX_DEV_SERVICES} services, got {}",
            services.len()
        ));
    }

    let mut env_prefixes = HashMap::<String, String>::with_capacity(services.len());
    let mut names: Vec<&String> = services.keys().collect();
    names.sort_unstable();
    for name in names {
        validate_service_name(name)?;
        let service = &services[name];
        if service.command.trim().is_empty() {
            return Err(format!(
                "invalid lpm.json data: services.{name}.command must not be empty"
            ));
        }
        for (field, port) in [("port", service.port), ("readyPort", service.ready_port)] {
            if port == Some(0) {
                return Err(format!(
                    "invalid lpm.json data: services.{name}.{field} must be between 1 and 65535"
                ));
            }
        }
        if !(1..=MAX_READY_TIMEOUT_SECS).contains(&service.ready_timeout) {
            return Err(format!(
                "invalid lpm.json data: services.{name}.readyTimeout must be between 1 and {MAX_READY_TIMEOUT_SECS} seconds"
            ));
        }
        if let Some(url) = service.ready_url.as_deref() {
            crate::ready::validate_ready_url(url).map_err(|error| {
                format!("invalid lpm.json data: services.{name}.readyUrl: {error}")
            })?;
        }

        let prefix = service_env_prefix(name);
        if let Some(existing) = env_prefixes.insert(prefix.clone(), name.clone()) {
            return Err(format!(
                "invalid lpm.json data: services {existing:?} and {name:?} produce the same peer environment prefix {prefix:?}; rename one service"
            ));
        }
    }

    crate::service_graph::topological_sort(services)
        .map(|_| ())
        .map_err(|error| format!("invalid lpm.json data: services: {error}"))
}

fn validate_service_name(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid lpm.json data: service name {name:?} must be 1-64 ASCII letters, digits, hyphens, or underscores and start with an ASCII letter"
        ))
    }
}

fn service_env_prefix(name: &str) -> String {
    name.bytes()
        .map(|byte| match byte {
            b'-' | b'_' => '_',
            byte => byte.to_ascii_uppercase() as char,
        })
        .collect()
}

fn validate_task_cache_globs(config: &LpmJsonConfig) -> Result<(), String> {
    let mut task_names: Vec<_> = config.tasks.keys().collect();
    task_names.sort_unstable();
    for task_name in task_names {
        let task = &config.tasks[task_name];
        for (field, patterns) in [("inputs", &task.inputs), ("outputs", &task.outputs)] {
            for pattern in patterns {
                lpm_common::validate_project_glob(pattern).map_err(|reason| {
                    format!(
                        "invalid lpm.json data: tasks.{task_name}.{field} contains invalid glob {pattern:?}: {reason}"
                    )
                })?;
            }
        }
    }
    Ok(())
}

fn validate_task_cache_env(config: &LpmJsonConfig) -> Result<(), ConfigReadError> {
    let mut task_names: Vec<_> = config.tasks.keys().collect();
    task_names.sort_unstable();
    for task_name in task_names {
        let Some(names) = &config.tasks[task_name].cache_env else {
            continue;
        };
        let path = format!("tasks.{task_name}.cacheEnv");
        for name in names {
            if name.is_empty() || name.contains(['*', '?', '[', ']']) {
                return Err(ConfigReadError::InvalidCacheEnv {
                    path: path.clone(),
                    pattern: name.clone(),
                    message: format!(
                        "invalid lpm.json data: {path} contains unsupported wildcard or empty name {name:?}; wildcards are not supported in `cacheEnv` — list exact environment variable names or omit `cacheEnv` to hash all inherited variables"
                    ),
                });
            }
        }
    }
    Ok(())
}

pub fn validated_cert_extra_permitted_dns(
    config: &LpmJsonConfig,
) -> Result<Vec<lpm_cert::name_constraints::AcceptedDnsEntry>, String> {
    let Some(cert) = config.cert.as_ref() else {
        return Ok(Vec::new());
    };
    if cert.extra_permitted_dns.is_empty() {
        return Ok(Vec::new());
    }
    lpm_cert::name_constraints::validate_extra_permitted_dns(
        &cert.extra_permitted_dns,
        cert.allow_public_dns,
    )
    .map_err(|e| format!("lpm.json `cert.extraPermittedDns` rejected: {e}"))
}

fn validate_and_normalize_local_domain_hosts(config: &mut LpmJsonConfig) -> Result<(), String> {
    let allow_public_dns = config
        .cert
        .as_ref()
        .is_some_and(|cert| cert.allow_public_dns);
    let mut seen: HashMap<String, String> = HashMap::new();

    let mut service_names: Vec<String> = config.services.keys().cloned().collect();
    service_names.sort();
    for service_name in service_names {
        let Some(raw_host) = config
            .services
            .get(&service_name)
            .and_then(|service| service.host.as_deref())
        else {
            continue;
        };
        let field = format!("services.{service_name}.host");
        let normalized = validate_local_domain_host_field(&field, raw_host, allow_public_dns)?;
        let service = config
            .services
            .get_mut(&service_name)
            .expect("service key collected from same map");
        service.host = Some(normalized.clone());
        insert_unique_local_domain_host(&mut seen, &normalized, &field)?;
    }

    if let Some(proxy) = config.proxy.as_mut()
        && let Some(raw_host) = proxy.host.as_deref()
    {
        let field = "proxy.host";
        let normalized = validate_local_domain_host_field(field, raw_host, allow_public_dns)?;
        proxy.host = Some(normalized.clone());
        insert_unique_local_domain_host(&mut seen, &normalized, field)?;
    }

    Ok(())
}

fn validate_local_domain_host_field(
    field: &str,
    host: &str,
    allow_public_dns: bool,
) -> Result<String, String> {
    let entries = [host.to_string()];
    let accepted =
        lpm_cert::name_constraints::validate_extra_permitted_dns(&entries, allow_public_dns)
            .map_err(|e| {
                e.to_string()
                    .replace("cert.extra_permitted_dns", field)
                    .replace("cert.extraPermittedDns", field)
            })?;
    let accepted = accepted
        .into_iter()
        .next()
        .ok_or_else(|| format!("{field} entry is empty"))?;
    Ok(accepted.host)
}

fn insert_unique_local_domain_host(
    seen: &mut HashMap<String, String>,
    host: &str,
    field: &str,
) -> Result<(), String> {
    if let Some(existing) = seen.insert(host.to_string(), field.to_string()) {
        return Err(format!(
            "lpm.json local domain host {host:?} is declared by both `{existing}` and `{field}`"
        ));
    }
    Ok(())
}

/// Resolve the `.env` file path for a given script name.
///
/// Checks `lpm.json` `env` mapping first. Returns the mapped file name
/// (e.g., `"dev"` → `".env.development"`) or `None` if no mapping exists.
pub fn resolve_env_mode(config: &LpmJsonConfig, script_name: &str) -> Option<String> {
    config.env.get(script_name).cloned()
}

/// Extract the env mode from a `.env.{mode}` filename.
///
/// e.g., `.env.development` → `Some("development")`
/// e.g., `.env` → `None`
///
/// Re-exported from `lpm_env::resolver` — canonical definition lives there.
pub fn extract_mode_from_env_path(env_path: &str) -> Option<&str> {
    lpm_env::extract_mode_from_env_path(env_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn an_unknown_env_schema_field_reads_as_a_typo_or_a_newer_field() {
        let error = parse_lpm_json(
            r#"{"envSchema":{"vars":{"API_URL":{"format":"url","rotateEvery":"30d"}}}}"#,
        )
        .unwrap_err();

        assert_eq!(
            error,
            "envSchema field \"rotateEvery\" at lpm.json/envSchema/vars/API_URL isn't one this LPM CLI knows. Check its spelling, or update the LPM CLI if a newer version wrote it."
        );
        let type_error =
            parse_lpm_json(r#"{"envSchema":{"vars":{"API_URL":{"required":"yes"}}}}"#).unwrap_err();
        assert!(type_error.contains("check envSchema field names and value types"));
    }

    #[test]
    fn bom_prefixed_configuration_preserves_service_validation() {
        let valid =
            "\u{feff}{\"services\":{\"web\":{\"command\":\"node server.js\",\"readyTimeout\":1}}}";
        assert_eq!(
            parse_lpm_json(valid).unwrap().services["web"].ready_timeout,
            1
        );
        let invalid = valid.replace("\"readyTimeout\":1", "\"readyTimeout\":0");
        assert!(
            parse_lpm_json(&invalid)
                .unwrap_err()
                .contains("readyTimeout")
        );
    }

    #[test]
    fn generated_schema_contains_documented_env_metadata_fields() {
        let schema = generate_schema();
        let properties = schema["properties"]
            .as_object()
            .expect("lpm.json schema must have root properties");

        assert!(properties["$schema"]["type"].is_array());
        assert_eq!(properties["$schema"]["format"], "uri");
        assert!(properties["vault"]["type"].is_array());
        assert!(properties["vaultSync"]["anyOf"].is_array());

        let env_rule = &schema["$defs"]["EnvVarRule"]["properties"];
        for field in [
            "required",
            "format",
            "pattern",
            "enum",
            "default",
            "secret",
            "client",
            "description",
        ] {
            assert!(
                env_rule.get(field).is_some(),
                "generated envSchema rule is missing `{field}`"
            );
        }
        assert_eq!(
            schema["$defs"]["EnvSchemaDefinition"]["properties"]["vars"]["propertyNames"]["pattern"],
            "^[A-Za-z_][A-Za-z0-9_]{0,255}$"
        );
    }

    #[test]
    fn generated_schema_publish_default_matches_effective_default() {
        let schema = generate_schema();

        assert_eq!(
            schema["$defs"]["PublishConfig"]["properties"]["registries"]["default"],
            serde_json::json!(["lpm"])
        );
        assert_eq!(PublishConfig::default().registries, vec!["lpm"]);
    }

    #[test]
    fn unknown_field_paths_reports_nested_typos_consistently_across_calls() {
        let document = serde_json::json!({"proxy": {"httpRediect": true}});

        assert_eq!(
            unknown_field_paths(&document),
            vec!["proxy.httpRediect".to_string()]
        );
        assert_eq!(
            unknown_field_paths(&document),
            vec!["proxy.httpRediect".to_string()]
        );
    }

    #[test]
    fn read_missing_lpm_json() {
        let dir = tempfile::tempdir().unwrap();
        let result = read_lpm_json(dir.path()).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn read_minimal_lpm_json() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm.json"), "{}").unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        assert!(config.runtime.is_empty());
        assert!(config.env.is_empty());
    }

    #[test]
    fn read_lpm_json_rejects_unsafe_vault_id() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm.json"), r#"{"vault":"../escape"}"#).unwrap();

        let error = read_lpm_json(dir.path()).expect_err("unsafe vault id must be rejected");

        assert!(error.contains("vault id"), "{error}");
        assert!(error.contains("path-traversal"), "{error}");
    }

    #[test]
    fn read_lpm_json_accepts_valid_cert_extra_permitted_dns() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{ "cert": { "extraPermittedDns": ["myapp.local", "api.test"] } }"#,
        )
        .unwrap();
        let cfg = read_lpm_json(dir.path()).unwrap().unwrap();
        let entries = cfg
            .cert
            .as_ref()
            .expect("cert block parsed")
            .extra_permitted_dns
            .clone();
        assert_eq!(
            entries,
            vec!["myapp.local".to_string(), "api.test".to_string()]
        );
        let accepted = validated_cert_extra_permitted_dns(&cfg).unwrap();
        assert_eq!(accepted.len(), 2);
        assert_eq!(accepted[0].exact_subtree, "myapp.local");
        assert_eq!(accepted[0].suffix_subtree, ".myapp.local");
    }

    #[test]
    fn read_lpm_json_rejects_wildcard_cert_entry() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{ "cert": { "extraPermittedDns": ["*.myapp.local"] } }"#,
        )
        .unwrap();
        let err = read_lpm_json(dir.path()).unwrap_err();
        assert!(
            err.contains("'*'"),
            "expected wildcard rejection, got {err}"
        );
        assert!(
            err.contains("cert.extraPermittedDns"),
            "error should name the offending config key, got {err}"
        );
    }

    #[test]
    fn read_lpm_json_rejects_public_tld_without_allow_flag() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{ "cert": { "extraPermittedDns": ["staging.example.com"] } }"#,
        )
        .unwrap();
        let err = read_lpm_json(dir.path()).unwrap_err();
        assert!(err.contains("non-local TLD"), "got {err}");
    }

    #[test]
    fn read_lpm_json_permits_public_tld_with_allow_flag() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{ "cert": { "extraPermittedDns": ["staging.example.com"], "allowPublicDns": true } }"#,
        )
        .unwrap();
        let cfg = read_lpm_json(dir.path()).unwrap().unwrap();
        assert_eq!(
            cfg.cert.unwrap().extra_permitted_dns,
            vec!["staging.example.com".to_string()]
        );
    }

    #[test]
    fn read_full_lpm_json() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
				"runtime": { "node": ">=22.0.0" },
				"env": {
					"dev": ".env.development",
					"staging": ".env.staging",
					"prod": ".env.production"
				}
			}"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        assert_eq!(config.runtime.get("node").unwrap(), ">=22.0.0");
        assert_eq!(config.env.get("dev").unwrap(), ".env.development");
        assert_eq!(config.env.len(), 3);
    }

    #[test]
    fn resolve_env_mode_found() {
        let config = LpmJsonConfig {
            env: [("dev".into(), ".env.development".into())].into(),
            ..Default::default()
        };
        assert_eq!(
            resolve_env_mode(&config, "dev"),
            Some(".env.development".into())
        );
    }

    #[test]
    fn resolve_env_mode_not_found() {
        let config = LpmJsonConfig::default();
        assert_eq!(resolve_env_mode(&config, "dev"), None);
    }

    #[test]
    fn extract_mode_from_path() {
        assert_eq!(
            extract_mode_from_env_path(".env.development"),
            Some("development")
        );
        assert_eq!(extract_mode_from_env_path(".env.staging"), Some("staging"));
        assert_eq!(extract_mode_from_env_path(".env"), None);
    }

    #[test]
    fn read_lpm_json_with_tasks() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
				"tasks": {
					"build": {
						"dependsOn": ["^build"],
						"cache": true,
						"outputs": ["dist/**"],
						"inputs": ["src/**", "package.json"]
					},
					"dev": {
						"command": "vite dev",
						"env": "development"
					},
					"test": {
						"cache": true
					}
				}
			}"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        assert_eq!(config.tasks.len(), 3);

        let build = &config.tasks["build"];
        assert!(build.cache);
        assert_eq!(build.outputs, vec!["dist/**"]);
        assert_eq!(build.depends_on, vec!["^build"]);
        assert!(build.has_upstream_deps());
        assert_eq!(build.upstream_tasks(), vec!["build"]);

        let dev = &config.tasks["dev"];
        assert_eq!(dev.command.as_deref(), Some("vite dev"));
        assert_eq!(dev.env.as_deref(), Some("development"));
        assert!(!dev.cache);
    }

    #[test]
    fn read_lpm_json_with_remote_cache() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
                "remoteCache": {
                    "enabled": true,
                    "team": "acme",
                    "url": "http://localhost:3000/v8",
                    "signature": true,
                    "readOnly": true,
                    "maxArtifactMib": 250,
                    "env": {
                        "include": ["CI"],
                        "exclude": ["*_TOKEN"],
                        "allowSecrets": true
                    }
                }
            }"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        let remote = config.remote_cache.expect("remote cache parsed");
        assert!(remote.enabled);
        assert_eq!(remote.team.as_deref(), Some("acme"));
        assert_eq!(remote.url.as_deref(), Some("http://localhost:3000/v8"));
        assert!(remote.signature);
        assert!(remote.read_only);
        assert_eq!(remote.max_artifact_mib, Some(250));
        assert_eq!(remote.env.include, vec!["CI"]);
        assert_eq!(remote.env.exclude, vec!["*_TOKEN"]);
        assert!(remote.env.allow_secrets);
        assert_eq!(remote.provider, RemoteCacheProvider::Lpm);
    }

    #[test]
    fn a_remote_cache_names_a_known_provider_and_nothing_else() {
        let parse = |provider: &str| {
            serde_json::from_str::<LpmJsonConfig>(&format!(
                r#"{{ "remoteCache": {{ "enabled": true, "provider": {provider} }} }}"#
            ))
            .map(|config| config.remote_cache.unwrap().provider)
        };

        assert_eq!(parse(r#""vercel""#).unwrap(), RemoteCacheProvider::Vercel);
        assert_eq!(parse(r#""lpm""#).unwrap(), RemoteCacheProvider::Lpm);
        assert_eq!(parse(r#""github""#).unwrap(), RemoteCacheProvider::Github);
        for unknown in [r#""Vercel""#, r#""turbo""#, r#""GitHub""#, "null"] {
            assert!(parse(unknown).is_err(), "{unknown}");
        }
    }

    #[test]
    fn read_lpm_json_with_services() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
				"services": {
					"web": {
						"command": "next dev",
						"port": 3000
					},
					"api": {
						"command": "node server.js",
						"port": 4000,
						"dependsOn": ["db"],
						"env": { "DATABASE_URL": "postgres://localhost:5432/myapp" }
					},
					"db": {
						"command": "docker compose up postgres",
						"readyPort": 5432,
						"readyTimeout": 60
					}
				}
			}"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        assert_eq!(config.services.len(), 3);

        let web = &config.services["web"];
        assert_eq!(web.command, "next dev");
        assert_eq!(web.port, Some(3000));
        assert!(web.depends_on.is_empty());

        let api = &config.services["api"];
        assert_eq!(api.command, "node server.js");
        assert_eq!(api.depends_on, vec!["db"]);
        assert_eq!(
            api.env.get("DATABASE_URL").unwrap(),
            "postgres://localhost:5432/myapp"
        );

        let db = &config.services["db"];
        assert_eq!(db.ready_port, Some(5432));
        assert_eq!(db.ready_timeout, 60);
        assert_eq!(db.effective_ready_port(), Some(5432));
    }

    #[test]
    fn read_lpm_json_rejects_duplicate_service_keys() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
                "services": {
                    "web": { "command": "node first.js" },
                    "web": { "command": "node second.js" }
                }
            }"#,
        )
        .unwrap();

        let error = read_lpm_json(dir.path()).unwrap_err();

        assert!(
            error.contains("duplicate service `web`"),
            "duplicate service error was not actionable: {error}"
        );
    }

    #[test]
    fn read_lpm_json_accepts_and_normalizes_local_domain_hosts() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
                "services": {
                    "web": {
                        "command": "next dev",
                        "port": 3000,
                        "host": "Web.App.Localhost"
                    }
                },
                "proxy": {
                    "host": "App.Localhost",
                    "port": 443,
                    "httpRedirect": false
                }
            }"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        assert_eq!(
            config.services["web"].host.as_deref(),
            Some("web.app.localhost")
        );
        let proxy = config.proxy.unwrap();
        assert_eq!(proxy.host.as_deref(), Some("app.localhost"));
        assert_eq!(proxy.port, Some(443));
        assert_eq!(proxy.http_redirect, Some(false));
    }

    #[test]
    fn read_lpm_json_rejects_duplicate_service_hosts() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
                "services": {
                    "api": { "command": "node api.js", "port": 4000, "host": "app.localhost" },
                    "web": { "command": "next dev", "port": 3000, "host": "APP.localhost" }
                }
            }"#,
        )
        .unwrap();

        let err = read_lpm_json(dir.path()).unwrap_err();
        assert!(err.contains("app.localhost"), "got {err}");
        assert!(err.contains("services.api.host"), "got {err}");
        assert!(err.contains("services.web.host"), "got {err}");
    }

    #[test]
    fn read_lpm_json_rejects_duplicate_service_and_proxy_host() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
                "services": {
                    "web": { "command": "next dev", "port": 3000, "host": "app.localhost" }
                },
                "proxy": { "host": "app.localhost" }
            }"#,
        )
        .unwrap();

        let err = read_lpm_json(dir.path()).unwrap_err();
        assert!(err.contains("services.web.host"), "got {err}");
        assert!(err.contains("proxy.host"), "got {err}");
    }

    #[test]
    fn read_lpm_json_accepts_service_host_without_port_for_auto_assignment() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
                "services": {
                    "web": { "command": "next dev", "host": "web.app.localhost" }
                }
            }"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        let web = &config.services["web"];
        assert_eq!(web.host.as_deref(), Some("web.app.localhost"));
        assert_eq!(web.port, None);
    }

    #[test]
    fn read_lpm_json_rejects_public_local_domain_host_without_allow_flag() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
                "services": {
                    "web": { "command": "next dev", "port": 3000, "host": "staging.example.com" }
                }
            }"#,
        )
        .unwrap();

        let err = read_lpm_json(dir.path()).unwrap_err();
        assert!(err.contains("non-local TLD"), "got {err}");
        assert!(err.contains("services.web.host"), "got {err}");
    }

    #[test]
    fn read_lpm_json_permits_public_local_domain_host_with_allow_flag() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
                "cert": { "allowPublicDns": true },
                "services": {
                    "web": { "command": "next dev", "port": 3000, "host": "staging.example.com" }
                }
            }"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        assert_eq!(
            config.services["web"].host.as_deref(),
            Some("staging.example.com")
        );
    }

    #[test]
    fn service_config_defaults() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"services": {"web": {"command": "npm run dev"}}}"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        let web = &config.services["web"];
        assert_eq!(web.port, None);
        assert!(web.depends_on.is_empty());
        assert!(!web.restart);
        assert!(!web.primary);
        assert_eq!(web.ready_timeout, 30);
        assert_eq!(web.effective_ready_port(), None);
    }

    #[test]
    fn service_config_default_uses_the_documented_readiness_timeout() {
        assert_eq!(ServiceConfig::default().ready_timeout, 30);
    }

    #[test]
    fn read_lpm_json_rejects_empty_service_commands() {
        let error = parse_lpm_json(r#"{"services":{"web":{"command":"  \t "}}}"#).unwrap_err();

        assert!(error.contains("services.web.command"), "{error}");
        assert!(error.contains("must not be empty"), "{error}");
    }

    #[test]
    fn read_lpm_json_rejects_zero_service_ports() {
        for field in ["port", "readyPort"] {
            let input =
                format!(r#"{{"services":{{"web":{{"command":"node server.js","{field}":0}}}}}}"#);
            let error = parse_lpm_json(&input).unwrap_err();

            assert!(error.contains(&format!("services.web.{field}")), "{error}");
            assert!(error.contains("between 1 and 65535"), "{error}");
        }
    }

    #[test]
    fn read_lpm_json_rejects_excessive_readiness_timeouts() {
        let error = parse_lpm_json(
            r#"{"services":{"web":{"command":"node server.js","readyTimeout":3601}}}"#,
        )
        .unwrap_err();

        assert!(error.contains("services.web.readyTimeout"), "{error}");
        assert!(error.contains("3600"), "{error}");
    }

    #[test]
    fn read_lpm_json_rejects_non_local_or_unsupported_readiness_urls() {
        for ready_url in [
            "https://localhost:3000/health",
            "http://metadata.internal/health",
            "not-a-url",
        ] {
            let input = serde_json::json!({
                "services": {
                    "web": {
                        "command": "node server.js",
                        "readyUrl": ready_url
                    }
                }
            });
            let error = parse_lpm_json(&input.to_string()).unwrap_err();

            assert!(error.contains("services.web.readyUrl"), "{error}");
        }
    }

    #[test]
    fn read_lpm_json_rejects_service_dependency_cycles() {
        let error = parse_lpm_json(
            r#"{
                "services": {
                    "api": {"command":"node api.js", "dependsOn":["web"]},
                    "web": {"command":"node web.js", "dependsOn":["api"]}
                }
            }"#,
        )
        .unwrap_err();

        assert!(error.contains("circular dependency"), "{error}");
    }

    #[test]
    fn read_lpm_json_rejects_missing_service_dependencies() {
        let error =
            parse_lpm_json(r#"{"services":{"api":{"command":"node api.js","dependsOn":["db"]}}}"#)
                .unwrap_err();

        assert!(error.contains("not defined in services"), "{error}");
    }

    #[test]
    fn read_lpm_json_rejects_peer_environment_prefix_collisions() {
        for (first, second) in [("api-v2", "api_v2"), ("api", "API")] {
            let input = serde_json::json!({
                "services": {
                    first: {"command": "node first.js"},
                    second: {"command": "node second.js"}
                }
            });
            let error = parse_lpm_json(&input.to_string()).unwrap_err();

            assert!(error.contains("environment prefix"), "{error}");
            assert!(error.contains(first), "{error}");
            assert!(error.contains(second), "{error}");
        }
    }

    #[test]
    fn read_lpm_json_rejects_service_names_that_cannot_form_portable_env_keys() {
        let error =
            parse_lpm_json(r#"{"services":{"1api":{"command":"node server.js"}}}"#).unwrap_err();

        assert!(error.contains("service name"), "{error}");
        assert!(error.contains("start with an ASCII letter"), "{error}");
    }

    #[test]
    fn read_lpm_json_rejects_excessive_service_fanout() {
        let services = (0..257)
            .map(|index| {
                (
                    format!("service-{index}"),
                    serde_json::json!({"command": "node server.js"}),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let input = serde_json::json!({"services": services});

        let error = parse_lpm_json(&input.to_string()).unwrap_err();

        assert!(error.contains("at most 256 services"), "{error}");
    }

    #[test]
    fn read_lpm_json_with_tunnel() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"tunnel": {"domain": "acme-api.lpm.llc"}}"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        let tunnel = config.tunnel.unwrap();
        assert_eq!(tunnel.domain.as_deref(), Some("acme-api.lpm.llc"));
    }

    #[test]
    fn read_lpm_json_no_tunnel() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm.json"), r#"{"runtime":{"node":"22"}}"#).unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        assert!(config.tunnel.is_none());
    }

    #[test]
    fn read_lpm_json_invalid_json_returns_err() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm.json"), "{ invalid json !!!").unwrap();

        let result = read_lpm_json(dir.path());
        assert!(
            result.is_err(),
            "malformed lpm.json should return Err, not be silently swallowed"
        );
    }

    #[test]
    fn task_config_dep_parsing() {
        let t = TaskConfig {
            depends_on: vec!["^build".into(), "lint".into(), "^test".into()],
            ..Default::default()
        };
        assert!(t.has_upstream_deps());
        assert_eq!(t.upstream_tasks(), vec!["build", "test"]);
        assert_eq!(t.local_deps(), vec!["lint"]);
    }

    // bare "^" and double-prefix "^^build" edge cases
    #[test]
    fn upstream_tasks_filters_bare_caret_and_double_prefix() {
        let t = TaskConfig {
            depends_on: vec![
                "^build".into(),
                "^".into(),      // bare caret → should be filtered out
                "^^test".into(), // double prefix → should be filtered out
                "lint".into(),   // local dep → not in upstream
            ],
            ..Default::default()
        };
        assert_eq!(t.upstream_tasks(), vec!["build"]);
    }

    #[test]
    fn read_lpm_json_with_publish_config() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{
				"publish": {
					"registries": ["lpm", "npm"],
					"npm": {
						"name": "@tolga/highlight",
						"access": "public",
						"tag": "latest",
						"registry": "https://registry.npmjs.org",
						"otpRequired": true
					}
				}
			}"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        let publish = config.publish.unwrap();
        assert_eq!(publish.registries, vec!["lpm", "npm"]);

        let npm = publish.npm.unwrap();
        assert_eq!(npm.name.as_deref(), Some("@tolga/highlight"));
        assert_eq!(npm.access.as_deref(), Some("public"));
        assert_eq!(npm.tag.as_deref(), Some("latest"));
        assert_eq!(npm.registry.as_deref(), Some("https://registry.npmjs.org"));
        assert_eq!(npm.otp_required, Some(true));
    }

    #[test]
    fn read_lpm_json_publish_config_defaults() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"publish": {"registries": ["npm"]}}"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        let publish = config.publish.unwrap();
        assert_eq!(publish.registries, vec!["npm"]);
        assert!(publish.npm.is_none());
    }

    #[test]
    fn cli_flags_override_lpm_json_config() {
        // Simulates the merge logic: CLI flags take precedence over lpm.json
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"publish": {"registries": ["lpm"]}}"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        let config_registries = config.publish.as_ref().map(|p| &p.registries);

        // CLI --npm flag overrides config
        let cli_npm = true;
        let cli_lpm = false;

        let targets: Vec<&str> = if cli_npm || cli_lpm {
            // CLI flags present — use them, ignore config
            let mut t = Vec::new();
            if cli_lpm {
                t.push("lpm");
            }
            if cli_npm {
                t.push("npm");
            }
            t
        } else if let Some(regs) = config_registries {
            regs.iter().map(|s| s.as_str()).collect()
        } else {
            vec!["lpm"]
        };

        assert_eq!(targets, vec!["npm"], "CLI --npm should override config");
    }

    #[test]
    fn default_to_lpm_when_no_config() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm.json"), r#"{}"#).unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        assert!(config.publish.is_none());
    }

    #[test]
    fn local_deps_filters_bare_caret_and_double_prefix() {
        let t = TaskConfig {
            depends_on: vec![
                "^build".into(),
                "^".into(),      // bare caret → should be filtered out
                "^^test".into(), // double prefix → should be filtered out
                "lint".into(),
            ],
            ..Default::default()
        };
        // "^" and "^^test" start with '^' so they are NOT local deps,
        // but they should not appear as valid upstream either.
        // local_deps should only return "lint"
        assert_eq!(t.local_deps(), vec!["lint"]);
    }

    // ── HTTPS auto-detection from lpm.json ──

    #[test]
    fn read_lpm_json_with_https_true() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm.json"), r#"{"https": true}"#).unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        assert_eq!(config.https, Some(true));
    }

    #[test]
    fn read_lpm_json_with_https_false() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm.json"), r#"{"https": false}"#).unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        assert_eq!(config.https, Some(false));
    }

    #[test]
    fn read_lpm_json_without_https_defaults_none() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm.json"), "{}").unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        assert_eq!(config.https, None);
    }

    #[test]
    fn read_lpm_json_with_https_and_tunnel() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"https": true, "tunnel": {"domain": "acme.lpm.llc"}}"#,
        )
        .unwrap();

        let config = read_lpm_json(dir.path()).unwrap().unwrap();
        assert_eq!(config.https, Some(true));
        assert_eq!(
            config.tunnel.as_ref().and_then(|t| t.domain.as_deref()),
            Some("acme.lpm.llc")
        );
    }
    #[test]
    fn malformed_secret_schema_literals_never_appear_in_parse_errors() {
        for rule in [
            r#"{"secret":true,"default":918273645}"#,
            r#"{"enum":[918273645],"secret":true}"#,
            r#"{"secret":true,"format":"private-fixture-value"}"#,
            r#"{"empty":"private-fixture-value","secret":true}"#,
        ] {
            let input = format!(r#"{{"envSchema":{{"vars":{{"TOKEN":{rule}}}}}}}"#);
            let error = parse_lpm_json(&input).unwrap_err();
            assert!(!error.contains("918273645"), "{error}");
            assert!(!error.contains("private-fixture-value"), "{error}");
            assert!(error.contains("envSchema"));
        }
    }

    #[test]
    fn workspace_root_task_defaults_inherit_only_matching_member_scripts() {
        let root = parse_lpm_json(
            r#"{
                "tasks": {
                    "build": {
                        "command": "echo root-only",
                        "dependsOn": ["^build"],
                        "cache": true,
                        "outputs": ["dist/**"]
                    },
                    "test": {
                        "dependsOn": ["build"],
                        "cache": true,
                        "outputs": ["coverage/**"]
                    }
                }
            }"#,
        )
        .unwrap();

        let member_scripts = HashMap::from([("build".to_string(), "tsc".to_string())]);
        let effective =
            inherit_workspace_root_tasks(Path::new("/repo"), &root, None, &member_scripts)
                .expect("matching script must inherit root task config");

        let build = effective.tasks.get("build").expect("build inherited");
        assert_eq!(
            build.command, None,
            "root command must not override member package.json script"
        );
        assert_eq!(build.depends_on, vec!["^build"]);
        assert!(build.cache);
        assert_eq!(build.outputs, vec!["dist/**"]);
        assert!(
            !effective.tasks.contains_key("test"),
            "root task must not materialize when member lacks matching script"
        );
    }

    #[test]
    fn member_task_config_overrides_root_fields_and_replaces_arrays() {
        let root = parse_lpm_json(
            r#"{
                "tasks": {
                    "build": {
                        "dependsOn": ["^build"],
                        "cache": true,
                        "outputs": ["dist/**"],
                        "inputs": ["src/**"]
                    }
                }
            }"#,
        )
        .unwrap();
        let member = parse_lpm_json(
            r#"{
                "tasks": {
                    "build": {
                        "outputs": [".next/**"],
                        "dependsOn": []
                    }
                }
            }"#,
        )
        .unwrap();

        let member_scripts = HashMap::from([("build".to_string(), "next build".to_string())]);
        let effective =
            inherit_workspace_root_tasks(Path::new("/repo"), &root, Some(member), &member_scripts)
                .unwrap();
        let build = effective.tasks.get("build").unwrap();
        assert!(build.cache, "unspecified cache field inherits root true");
        assert_eq!(
            build.inputs,
            vec!["src/**"],
            "unspecified inputs inherits root"
        );
        assert_eq!(
            build.outputs,
            vec![".next/**"],
            "explicit member outputs replaces root outputs rather than concatenating"
        );
        assert!(
            build.depends_on.is_empty(),
            "explicit empty member dependsOn overrides root dependsOn"
        );

        let member_disable_cache =
            parse_lpm_json(r#"{ "tasks": { "build": { "cache": false } } }"#).unwrap();
        let disabled = inherit_workspace_root_tasks(
            Path::new("/repo"),
            &root,
            Some(member_disable_cache),
            &member_scripts,
        )
        .unwrap();
        assert!(
            !disabled.tasks["build"].cache,
            "explicit member cache=false must override root cache=true"
        );
    }

    #[test]
    fn workspace_env_contract_matches_catalog_missing_version_prerelease_and_skips_optional_peers()
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::create_dir_all(root.join("packages/cat")).unwrap();
        std::fs::create_dir_all(root.join("packages/nover")).unwrap();
        std::fs::create_dir_all(root.join("packages/pre")).unwrap();
        std::fs::create_dir_all(root.join("packages/optpeer")).unwrap();
        std::fs::create_dir_all(root.join("packages/broken-sibling")).unwrap();

        std::fs::write(
            root.join("package.json"),
            r#"{
                "name": "root",
                "private": true,
                "workspaces": ["apps/*", "packages/*"],
                "catalogs": { "default": { "@acme/cat": "^1.0.0" } }
            }"#,
        )
        .unwrap();

        std::fs::write(
            root.join("packages/cat/package.json"),
            r#"{"name":"@acme/cat","version":"1.2.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/cat/lpm.json"),
            r#"{"envSchema":{"vars":{"CAT_KEY":{"required":true}}}}"#,
        )
        .unwrap();

        std::fs::write(
            root.join("packages/nover/package.json"),
            r#"{"name":"@acme/nover"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/nover/lpm.json"),
            r#"{"envSchema":{"vars":{"NOVER_KEY":{"required":true}}}}"#,
        )
        .unwrap();

        std::fs::write(
            root.join("packages/pre/package.json"),
            r#"{"name":"@acme/pre","version":"1.0.0-beta.1"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/pre/lpm.json"),
            r#"{"envSchema":{"vars":{"PRE_KEY":{"required":true}}}}"#,
        )
        .unwrap();

        std::fs::write(
            root.join("packages/optpeer/package.json"),
            r#"{"name":"@acme/optpeer","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/optpeer/lpm.json"),
            r#"{"envSchema":{"vars":{"OPTPEER_KEY":{"required":true}}}}"#,
        )
        .unwrap();

        // Unrelated broken sibling must not break apps/web composition.
        std::fs::write(
            root.join("packages/broken-sibling/package.json"),
            "<<<<<<< HEAD\n{ invalid json",
        )
        .unwrap();

        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{
                "name": "@acme/web",
                "dependencies": {
                    "@acme/cat": "catalog:",
                    "@acme/nover": "*",
                    "@acme/pre": "*"
                },
                "peerDependencies": {
                    "@acme/optpeer": "^1.0.0"
                },
                "peerDependenciesMeta": {
                    "@acme/optpeer": { "optional": true }
                }
            }"#,
        )
        .unwrap();

        let cfg = read_lpm_json_with_workspace_env_contract(&root.join("apps/web"))
            .expect("composition must succeed despite unrelated broken sibling")
            .expect("effective config must be synthesized");
        let schema = cfg.env_schema.as_ref().expect("composed schema");
        assert!(
            schema.vars.contains_key("CAT_KEY"),
            "catalog dep must match"
        );
        assert!(
            schema.vars.contains_key("NOVER_KEY"),
            "versionless member must match *"
        );
        assert!(
            schema.vars.contains_key("PRE_KEY"),
            "prerelease member must match *"
        );
        assert!(
            !schema.vars.contains_key("OPTPEER_KEY"),
            "optional peer must not impose required env vars"
        );

        let meta = cfg.env_contract_origins.as_ref().expect("contract origins");
        meta.verify_dependency_schemas()
            .expect("freshness must pass before edits");
        std::fs::write(
            root.join("packages/cat/lpm.json"),
            r#"{"envSchema":{"vars":{"CAT_KEY":{"required":true,"secret":true}}}}"#,
        )
        .unwrap();
        assert!(
            meta.verify_dependency_schemas().is_err(),
            "inline dependency lpm.json edit must invalidate freshness"
        );
    }

    #[test]
    fn workspace_env_contract_fails_closed_on_malformed_consumer_manifest_and_preserves_error_class()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("apps/web/package.json"), "{ invalid json").unwrap();
        std::fs::write(
            root.join("apps/web/lpm.json"),
            r#"{"envSchema":{"vars":{}}}"#,
        )
        .unwrap();

        let err = read_lpm_json_with_workspace_env_contract_typed(&root.join("apps/web"))
            .expect_err("malformed consumer package.json must fail closed");
        assert!(matches!(err, LpmJsonContractError::Contract(_)));

        // Malformed local lpm.json must remain LpmJsonContractError::Read (maps to Task).
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web"}"#,
        )
        .unwrap();
        std::fs::write(root.join("apps/web/lpm.json"), "{ bad lpm json").unwrap();
        let read_err = read_lpm_json_with_workspace_env_contract_typed(&root.join("apps/web"))
            .expect_err("malformed lpm.json must fail");
        assert!(matches!(read_err, LpmJsonContractError::Read(_)));
    }

    #[test]
    fn workspace_env_contract_accepts_lossy_manifests_and_detects_unreadable_plain_range_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::create_dir_all(root.join("packages/lossy")).unwrap();
        std::fs::create_dir_all(root.join("packages/broken")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/lossy/package.json"),
            r#"{"name":"@acme/lossy","version":"1.0.0","dependencies":null,"peerDependencies":{"unknown":null},"peerDependenciesMeta":{"react":true}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/lossy/lpm.json"),
            r#"{"envSchema":{"vars":{"LOSSY_KEY":{"required":true}}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/broken/package.json"),
            r#"{"name":"@acme/broken","version":"1.0.0",}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/lossy":"^1.0.0"},"optionalDependencies":null}"#,
        )
        .unwrap();

        let cfg = read_lpm_json_with_workspace_env_contract(&root.join("apps/web"))
            .expect("lossy consumer and dependency manifests must parse like PackageJson")
            .expect("effective config must be composed");
        assert!(
            cfg.env_schema
                .as_ref()
                .expect("schema")
                .vars
                .contains_key("LOSSY_KEY")
        );

        // Plain-range edge to an unreadable sibling whose name is recoverable must fail closed.
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/broken":"^1.0.0"}}"#,
        )
        .unwrap();
        let err = read_lpm_json_with_workspace_env_contract(&root.join("apps/web"))
            .expect_err("plain-range edge to malformed sibling must fail closed");
        assert!(err.contains("@acme/broken"), "got: {err}");

        // Explicit workspace:latest or missing workspace:* target must fail closed.
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/lossy":"workspace:latest"}}"#,
        )
        .unwrap();
        assert!(
            read_lpm_json_with_workspace_env_contract(&root.join("apps/web")).is_err(),
            "workspace:latest must be rejected"
        );
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/missing":"workspace:*"}}"#,
        )
        .unwrap();
        assert!(
            read_lpm_json_with_workspace_env_contract(&root.join("apps/web")).is_err(),
            "missing workspace:* target must be rejected"
        );
    }

    #[test]
    fn toggling_dependency_strict_closure_changes_composed_schema_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::create_dir_all(root.join("packages/db")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/db/package.json"),
            r#"{"name":"@acme/db","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","dependencies":{"@acme/db":"workspace:*"}}"#,
        )
        .unwrap();

        std::fs::write(
            root.join("packages/db/lpm.json"),
            r#"{"envSchema":{"strictClosure":false,"vars":{"DATABASE_URL":{"required":true}}}}"#,
        )
        .unwrap();
        let fp_false = resolve_effective_schema_definition(&root.join("apps/web"))
            .unwrap()
            .fingerprint;

        std::fs::write(
            root.join("packages/db/lpm.json"),
            r#"{"envSchema":{"strictClosure":true,"vars":{"DATABASE_URL":{"required":true}}}}"#,
        )
        .unwrap();
        let fp_true = resolve_effective_schema_definition(&root.join("apps/web"))
            .unwrap()
            .fingerprint;

        assert_ne!(
            fp_false, fp_true,
            "toggling strictClosure on a dependency must change composed fingerprint"
        );
    }

    #[test]
    fn scoped_workspace_env_contract_cache_reuses_and_clears_after_invalidation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::create_dir_all(root.join("packages/db")).unwrap();
        std::fs::create_dir_all(root.join("packages/plain")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/db/package.json"),
            r#"{"name":"@acme/db","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/plain/package.json"),
            r#"{"name":"@acme/plain","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","dependencies":{"@acme/db":"workspace:*","@acme/plain":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/db/lpm.json"),
            r#"{"envSchema":{"vars":{"DB_URL":{"required":true}}}}"#,
        )
        .unwrap();

        with_workspace_env_contract_cache(|| {
            let web_dir = root.join("apps/web");
            {
                let _exclusive = CACHE_EPOCH_TEST_LOCK
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                let first = read_lpm_json_with_workspace_env_contract(&web_dir)
                    .unwrap()
                    .expect("composed schema");
                assert!(
                    first
                        .env_schema
                        .as_ref()
                        .unwrap()
                        .vars
                        .contains_key("DB_URL")
                );
                let meta = first.env_contract_origins.as_ref().expect("origins");
                // Even though `@acme/plain` has no `lpm.json`, it must remain tracked in
                // `dependency_freshness` so adding an `lpm.json` there invalidates freshness.
                let plain_canon = root.join("packages/plain").canonicalize().unwrap();
                assert!(
                    meta.dependency_freshness
                        .iter()
                        .any(|entry| entry.dir == plain_canon),
                    "non-contributing sibling dependency must remain tracked in dependency_freshness"
                );

                // Edit disk while cache is warm, then verify explicit clear observes the edit.
                std::fs::write(
                    root.join("packages/plain/lpm.json"),
                    r#"{"envSchema":{"vars":{"PLAIN_KEY":{"required":true}}}}"#,
                )
                .unwrap();
                let cached = read_lpm_json_with_workspace_env_contract(&web_dir)
                    .unwrap()
                    .expect("cached schema");
                assert!(
                    !cached
                        .env_schema
                        .as_ref()
                        .unwrap()
                        .vars
                        .contains_key("PLAIN_KEY"),
                    "scoped cache should serve memoized result before invalidation"
                );
            }

            clear_workspace_env_contract_cache();
            let refreshed = read_lpm_json_with_workspace_env_contract(&web_dir)
                .unwrap()
                .expect("refreshed schema");
            assert!(
                refreshed
                    .env_schema
                    .as_ref()
                    .unwrap()
                    .vars
                    .contains_key("PLAIN_KEY"),
                "clearing scoped cache must observe dependency edits made by an earlier script"
            );
        });
    }

    fn write_test_sync_noop_state(
        root: &Path,
        glob_parent_rels: &[&str],
        absent_scan_roots: &[&str],
        targets: &[(&str, &str, bool)],
    ) {
        let file_stamp_json = |path: &Path| {
            let meta = std::fs::symlink_metadata(path).unwrap();
            let (mtime_sec, mtime_nsec, ctime_sec, ctime_nsec) =
                metadata_timestamps_for_stamp(&meta).unwrap();
            serde_json::json!({
                "size": meta.len(),
                "mtime_sec": mtime_sec,
                "mtime_nsec": mtime_nsec,
                "ctime_sec": ctime_sec,
                "ctime_nsec": ctime_nsec,
            })
        };
        let dir_stamp_json = |rel: &str| {
            let full = if rel.is_empty() {
                root.to_path_buf()
            } else {
                root.join(rel)
            };
            let meta = std::fs::symlink_metadata(&full).unwrap();
            let (mtime_sec, mtime_nsec, ctime_sec, ctime_nsec) =
                metadata_timestamps_for_stamp(&meta).unwrap();
            serde_json::json!({
                "rel_path": rel,
                "mtime_sec": mtime_sec,
                "mtime_nsec": mtime_nsec,
                "ctime_sec": ctime_sec,
                "ctime_nsec": ctime_nsec,
            })
        };
        let target_json: Vec<_> = targets
            .iter()
            .map(|(name, rel, absent)| {
                let pkg = if *rel == "." {
                    root.join("package.json")
                } else {
                    root.join(rel).join("package.json")
                };
                serde_json::json!({
                    "name": name,
                    "rel_path": rel,
                    "pkg_stamp": file_stamp_json(&pkg),
                    "manifest_name_absent": absent,
                })
            })
            .collect();
        let dir_stamps: Vec<_> = glob_parent_rels
            .iter()
            .map(|rel| dir_stamp_json(rel))
            .collect();
        let state = serde_json::json!({
            "schema": WORKSPACE_SYNC_NOOP_SCHEMA,
            "pnpm_workspace_yaml": serde_json::Value::Null,
            "yarnrc_yml": serde_json::Value::Null,
            "glob_parent_dirs": dir_stamps,
            "absent_scan_roots": absent_scan_roots,
            "targets": target_json,
        });
        std::fs::create_dir_all(root.join(".lpm")).unwrap();
        std::fs::write(
            root.join(".lpm/workspace-sync-noop.json"),
            serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn verified_member_index_composes_dep_env_schema_and_observes_lpm_json_edits() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::create_dir_all(root.join("packages/db")).unwrap();
        std::fs::create_dir_all(root.join("packages/unused")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/db/package.json"),
            r#"{"name":"@acme/db","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/unused/package.json"),
            r#"{"name":"@acme/unused","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","dependencies":{"@acme/db":"workspace:*"}}"#,
        )
        .unwrap();
        write_test_sync_noop_state(
            root,
            &["apps", "packages"],
            &[],
            &[
                ("root", ".", false),
                ("@acme/web", "apps/web", false),
                ("@acme/db", "packages/db", false),
                ("@acme/unused", "packages/unused", false),
            ],
        );

        let web_dir = root.join("apps/web");
        // No lpm.json yet -> fast path resolves to Ok(None).
        let empty = read_lpm_json_with_workspace_env_contract(&web_dir).unwrap();
        assert!(empty.is_none(), "no envSchema should yield None");

        // Adding packages/db/lpm.json without touching package.json or workspace-sync-noop.json
        // must still be observed immediately by the verified-index fast path.
        std::fs::write(
            root.join("packages/db/lpm.json"),
            r#"{"envSchema":{"vars":{"DB_URL":{"required":true}}}}"#,
        )
        .unwrap();
        let composed = read_lpm_json_with_workspace_env_contract(&web_dir)
            .unwrap()
            .expect("lpm.json added to reachable dep must be composed");
        assert!(
            composed
                .env_schema
                .as_ref()
                .unwrap()
                .vars
                .contains_key("DB_URL")
        );
    }

    #[test]
    fn verified_member_index_falls_back_when_sibling_manifest_or_parent_dir_changes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::create_dir_all(root.join("packages/db")).unwrap();
        std::fs::create_dir_all(root.join("packages/other")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/db/package.json"),
            r#"{"name":"@acme/db","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/other/package.json"),
            r#"{"name":"@acme/other","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","dependencies":{"@acme/db":"workspace:*"}}"#,
        )
        .unwrap();
        write_test_sync_noop_state(
            root,
            &["apps", "packages"],
            &[],
            &[
                ("root", ".", false),
                ("@acme/web", "apps/web", false),
                ("@acme/db", "packages/db", false),
                ("@acme/other", "packages/other", false),
            ],
        );

        let web_dir = root.join("apps/web");
        assert!(
            read_lpm_json_with_workspace_env_contract(&web_dir)
                .unwrap()
                .is_none()
        );

        // Mutating an unrelated sibling's package.json to duplicate `@acme/db` must
        // invalidate pkg_stamp, fall back to full discovery, and fail closed.
        std::fs::write(
            root.join("packages/other/package.json"),
            r#"{"name":"@acme/db","version":"2.0.0","extra":"size-change"}"#,
        )
        .unwrap();
        let dup_err = read_lpm_json_with_workspace_env_contract(&web_dir)
            .expect_err("duplicate member name after stamp drift must fail closed");
        assert!(dup_err.contains("ambiguous"), "got: {dup_err}");

        // Restore `other`, re-stamp, then add a brand-new sibling directory `packages/dup-db`.
        // `packages/` DirStamp drift must trigger fallback and fail closed.
        std::fs::write(
            root.join("packages/other/package.json"),
            r#"{"name":"@acme/other","version":"1.0.0"}"#,
        )
        .unwrap();
        write_test_sync_noop_state(
            root,
            &["apps", "packages"],
            &[],
            &[
                ("root", ".", false),
                ("@acme/web", "apps/web", false),
                ("@acme/db", "packages/db", false),
                ("@acme/other", "packages/other", false),
            ],
        );
        std::fs::create_dir_all(root.join("packages/dup-db")).unwrap();
        std::fs::write(
            root.join("packages/dup-db/package.json"),
            r#"{"name":"@acme/db","version":"1.0.0"}"#,
        )
        .unwrap();
        let dir_err = read_lpm_json_with_workspace_env_contract(&web_dir)
            .expect_err("new sibling directory duplicating member name must fail closed");
        assert!(dir_err.contains("ambiguous"), "got: {dir_err}");
    }

    #[test]
    fn verified_member_index_invalidates_when_absent_glob_scan_root_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","dependencies":{"@acme/db":"^1.0.0"}}"#,
        )
        .unwrap();
        let watch = lpm_workspace::workspace_discovery_watch_targets(root).unwrap();
        let existing: Vec<String> = watch
            .existing_dirs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let absent: Vec<String> = watch
            .absent_scan_roots
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(absent, vec!["packages".to_string()]);
        let existing_refs: Vec<&str> = existing.iter().map(String::as_str).collect();
        let absent_refs: Vec<&str> = absent.iter().map(String::as_str).collect();
        write_test_sync_noop_state(
            root,
            &existing_refs,
            &absent_refs,
            &[("root", ".", false), ("@acme/web", "apps/web", false)],
        );

        let web_dir = root.join("apps/web");
        assert!(
            read_lpm_json_with_workspace_env_contract(&web_dir)
                .unwrap()
                .is_none()
        );

        // Creating the previously absent `packages/` scan root with a matching
        // member must invalidate the index and compose its envSchema.
        std::fs::create_dir_all(root.join("packages/db")).unwrap();
        std::fs::write(
            root.join("packages/db/package.json"),
            r#"{"name":"@acme/db","version":"1.2.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/db/lpm.json"),
            r#"{"envSchema":{"strictClosure":true,"vars":{"DB_URL":{"required":true}}}}"#,
        )
        .unwrap();

        let composed = read_lpm_json_with_workspace_env_contract(&web_dir)
            .unwrap()
            .expect("new member under previously absent scan root must compose envSchema");
        let schema = composed.env_schema.as_ref().expect("composed schema");
        assert!(schema.vars.contains_key("DB_URL"));
        assert!(schema.strict_closure);
    }

    #[cfg(unix)]
    #[test]
    fn verified_member_index_skips_fifo_state_file_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::create_dir_all(root.join("packages/db")).unwrap();
        std::fs::create_dir_all(root.join(".lpm")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/db/package.json"),
            r#"{"name":"@acme/db","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/db/lpm.json"),
            r#"{"envSchema":{"vars":{"DB_URL":{"required":true}}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","dependencies":{"@acme/db":"workspace:*"}}"#,
        )
        .unwrap();

        let fifo_path = root.join(".lpm/workspace-sync-noop.json");
        let c_path = std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: Valid NUL-terminated path passed to POSIX mkfifo.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

        let composed = read_lpm_json_with_workspace_env_contract(&root.join("apps/web"))
            .unwrap()
            .expect("FIFO sync-noop state must be skipped non-blockingly and fall back");
        assert!(
            composed
                .env_schema
                .as_ref()
                .unwrap()
                .vars
                .contains_key("DB_URL")
        );
    }

    #[test]
    fn scoped_workspace_env_contract_cache_invalidates_after_captured_child_and_cross_thread_clear()
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::create_dir_all(root.join("packages/db")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/db/package.json"),
            r#"{"name":"@acme/db","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","dependencies":{"@acme/db":"workspace:*"}}"#,
        )
        .unwrap();

        let web_dir = root.join("apps/web");
        with_workspace_env_contract_cache(|| {
            assert!(
                read_lpm_json_with_workspace_env_contract(&web_dir)
                    .unwrap()
                    .is_none()
            );

            // Spawn a captured shell child (which goes through ChildWait::drop)
            // and mutate packages/db/lpm.json.
            let empty_envs = HashMap::new();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let cmd = crate::shell::ShellCommand {
                command: "echo ok",
                cwd: root,
                path: &path_env,
                envs: &empty_envs,
                remove_envs: &[],
            };
            let out = crate::shell::spawn_shell_capture(&cmd).unwrap();
            assert!(out.status.success());

            std::fs::write(
                root.join("packages/db/lpm.json"),
                r#"{"envSchema":{"vars":{"DB_URL":{"required":true}}}}"#,
            )
            .unwrap();
            let after_child = read_lpm_json_with_workspace_env_contract(&web_dir)
                .unwrap()
                .expect("captured child exit must invalidate scoped cache");
            assert!(
                after_child
                    .env_schema
                    .as_ref()
                    .unwrap()
                    .vars
                    .contains_key("DB_URL")
            );

            // A clear invoked on a worker thread (e.g. parallel task runner)
            // must also invalidate the main thread's scoped cache via the epoch.
            std::fs::write(
                root.join("packages/db/lpm.json"),
                r#"{"envSchema":{"vars":{"DB_URL":{"required":true},"EXTRA_KEY":{"required":true}}}}"#,
            )
            .unwrap();
            std::thread::spawn(clear_workspace_env_contract_cache)
                .join()
                .unwrap();
            let after_thread = read_lpm_json_with_workspace_env_contract(&web_dir)
                .unwrap()
                .expect("cross-thread clear must invalidate main thread scoped cache");
            assert!(
                after_thread
                    .env_schema
                    .as_ref()
                    .unwrap()
                    .vars
                    .contains_key("EXTRA_KEY")
            );

            // `child_io::run_cancellable` bypasses `ExecutionSignals` and must
            // also invalidate the scoped cache on exit.
            let stop = std::sync::atomic::AtomicBool::new(false);
            let mut cancellable = if cfg!(windows) {
                let mut c = std::process::Command::new("cmd");
                c.args(["/C", "echo ok"]);
                c
            } else {
                let mut c = std::process::Command::new("sh");
                c.args(["-c", "echo ok"]);
                c
            };
            let status = crate::child_io::run_cancellable(&mut cancellable, &stop, None).unwrap();
            assert!(status.success());

            std::fs::write(
                root.join("packages/db/lpm.json"),
                r#"{"envSchema":{"vars":{"DB_URL":{"required":true},"EXTRA_KEY":{"required":true},"CANCELLABLE_KEY":{"required":true}}}}"#,
            )
            .unwrap();
            let after_cancellable = read_lpm_json_with_workspace_env_contract(&web_dir)
                .unwrap()
                .expect("run_cancellable exit must invalidate scoped cache");
            assert!(
                after_cancellable
                    .env_schema
                    .as_ref()
                    .unwrap()
                    .vars
                    .contains_key("CANCELLABLE_KEY")
            );
        });
    }

    #[test]
    fn seed_verified_workspace_member_index_ignores_index_from_prior_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("apps/web")).unwrap();
        std::fs::create_dir_all(root.join("packages/db")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["apps/*","packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/db/package.json"),
            r#"{"name":"@acme/renamed","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/db/lpm.json"),
            r#"{"envSchema":{"vars":{"NEW_KEY":{"required":true}}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/package.json"),
            r#"{"name":"@acme/web","dependencies":{"@acme/renamed":"^1.0.0"}}"#,
        )
        .unwrap();

        with_workspace_env_contract_cache(|| {
            let stale_epoch = current_workspace_env_contract_cache_epoch();
            let stale_index = VerifiedWorkspaceMemberIndex {
                root: root.to_path_buf(),
                entries: vec![
                    VerifiedWorkspaceMemberEntry {
                        name: Some("root".to_string()),
                        rel_path: ".".to_string(),
                    },
                    VerifiedWorkspaceMemberEntry {
                        name: Some("@acme/web".to_string()),
                        rel_path: "apps/web".to_string(),
                    },
                    VerifiedWorkspaceMemberEntry {
                        name: Some("@acme/old".to_string()),
                        rel_path: "packages/db".to_string(),
                    },
                ],
            };
            // Another thread clears the cache (advancing the epoch) before the
            // stale pre-invalidation index is seeded.
            std::thread::spawn(clear_workspace_env_contract_cache)
                .join()
                .unwrap();
            seed_verified_workspace_member_index(stale_index, stale_epoch);

            let resolved = read_lpm_json_with_workspace_env_contract(&root.join("apps/web"))
                .unwrap()
                .expect("stale pre-epoch seed must be ignored so full discovery finds NEW_KEY");
            assert!(
                resolved
                    .env_schema
                    .as_ref()
                    .unwrap()
                    .vars
                    .contains_key("NEW_KEY")
            );
        });
    }

    #[test]
    fn parse_lpm_json_rejects_unknown_top_level_key_with_suggestion() {
        let err = parse_lpm_json(r#"{"taskss":{}}"#)
            .expect_err("unknown top-level key must fail at parse time");
        assert!(err.contains("taskss"), "error should name path: {err}");
        assert!(err.contains("tasks"), "error should suggest `tasks`: {err}");
    }

    #[test]
    fn parse_lpm_json_rejects_unknown_task_key_with_path_and_suggestion() {
        let err = parse_lpm_json(r#"{"tasks":{"build":{"dependsOnn":["^build"]}}}"#)
            .expect_err("unknown key inside tasks.build must fail at parse time");
        assert!(
            err.contains("tasks.build.dependsOnn"),
            "error should include full JSON path: {err}"
        );
        assert!(
            err.contains("dependsOn"),
            "error should suggest `dependsOn`: {err}"
        );
    }

    #[test]
    fn parse_lpm_json_rejects_unknown_service_key_with_path_and_suggestion() {
        let err =
            parse_lpm_json(r#"{"services":{"web":{"command":"node srv.js","readyPortt":3000}}}"#)
                .expect_err("unknown key inside services.web must fail at parse time");
        assert!(
            err.contains("services.web.readyPortt"),
            "error should include full JSON path: {err}"
        );
        assert!(
            err.contains("readyPort"),
            "error should suggest `readyPort`: {err}"
        );
    }

    #[test]
    fn parse_lpm_json_rejects_unknown_environment_key_with_path_and_suggestion() {
        let err = parse_lpm_json(
            r#"{"environments":{"staging":{"extendss":"base","file":".env.staging"}}}"#,
        )
        .expect_err("unknown key inside environments.staging must fail at parse time");
        assert!(
            err.contains("environments.staging.extendss"),
            "error should include full JSON path: {err}"
        );
        assert!(
            err.contains("extends"),
            "error should suggest `extends`: {err}"
        );
    }

    #[test]
    fn parse_lpm_json_allows_schema_and_extension_keys() {
        let cfg = parse_lpm_json(
            r#"{
                "$schema": "https://cli.lpm.dev/schemas/lpm.json",
                "x-custom": {"any": [1, 2, 3]},
                "tasks": {
                    "build": {
                        "cache": true,
                        "outputs": ["dist/**"],
                        "x-owner": "platform"
                    }
                },
                "services": {
                    "web": {
                        "command": "node server.js",
                        "x-note": "local only"
                    }
                },
                "environments": {
                    "staging": {
                        "file": ".env.staging",
                        "x-tier": "preprod"
                    }
                }
            }"#,
        )
        .expect("$schema and x-* extension keys must be accepted");
        assert!(cfg.tasks["build"].cache);
    }

    #[test]
    fn parse_lpm_json_rejects_wildcards_in_cache_env() {
        let err = parse_lpm_json(
            r#"{"tasks":{"build":{"cache":true,"cacheEnv":["NEXT_PUBLIC_*"],"outputs":["dist/**"]}}}"#,
        )
        .expect_err("wildcard in cacheEnv must fail closed at parse time");
        assert!(
            err.contains("tasks.build.cacheEnv"),
            "error should name config path: {err}"
        );
        assert!(
            err.contains("NEXT_PUBLIC_*"),
            "error should name offending pattern: {err}"
        );
    }

    #[test]
    fn workspace_member_inherits_root_remote_cache_policy() {
        let root_cfg = parse_lpm_json(
            r#"{
                "remoteCache": {
                    "enabled": true,
                    "provider": "vercel",
                    "readOnly": true,
                    "signature": true,
                    "env": { "exclude": ["*"] }
                },
                "tasks": {
                    "build": { "cache": true, "outputs": ["dist/**"] }
                }
            }"#,
        )
        .unwrap();
        let member_scripts = HashMap::from([("build".to_string(), "tsc".to_string())]);
        let merged =
            inherit_workspace_root_tasks(Path::new("/ws"), &root_cfg, None, &member_scripts)
                .expect("member with build script must inherit root config");
        let remote = merged
            .remote_cache
            .expect("member must inherit root remoteCache settings");
        assert!(remote.enabled);
        assert_eq!(remote.provider, RemoteCacheProvider::Vercel);
        assert!(remote.read_only);
        assert!(remote.signature);
        assert_eq!(remote.env.exclude, vec!["*".to_string()]);
    }

    #[test]
    fn workspace_member_cannot_weaken_root_remote_cache_security_policy() {
        let root_cfg = parse_lpm_json(
            r#"{
                "remoteCache": {
                    "enabled": true,
                    "provider": "vercel",
                    "readOnly": true,
                    "signature": true,
                    "env": { "exclude": ["SECRET_*"] }
                }
            }"#,
        )
        .unwrap();
        let member_cfg = parse_lpm_json(
            r#"{
                "remoteCache": {
                    "enabled": true,
                    "provider": "vercel",
                    "readOnly": false,
                    "signature": false,
                    "env": { "allowSecrets": true }
                },
                "tasks": {
                    "build": { "cache": true, "outputs": ["dist/**"] }
                }
            }"#,
        )
        .unwrap();
        let member_scripts = HashMap::from([("build".to_string(), "tsc".to_string())]);
        let merged = inherit_workspace_root_tasks(
            Path::new("/ws"),
            &root_cfg,
            Some(member_cfg),
            &member_scripts,
        )
        .expect("member must inherit root remoteCache policy even without root tasks");
        let remote = merged.remote_cache.expect("remoteCache must be present");
        assert!(remote.read_only, "member must not disable root readOnly");
        assert!(remote.signature, "member must not disable root signature");
        assert!(
            remote.env.exclude.contains(&"SECRET_*".to_string()),
            "root env.exclude must be preserved"
        );
        assert!(
            !remote.env.allow_secrets,
            "member must not enable allowSecrets when root keeps it false"
        );
    }

    #[test]
    fn parse_lpm_json_rejects_unknown_keys_in_nested_config_blocks_and_allows_x_extensions() {
        let cases = [
            (
                r#"{"remoteCache":{"enbled":true}}"#,
                "remoteCache.enbled",
                "enbled",
                Some("enabled"),
            ),
            (
                r#"{"remoteCache":{"env":{"allowSecretss":true}}}"#,
                "remoteCache.env.allowSecretss",
                "allowSecretss",
                Some("allowSecrets"),
            ),
            (
                r#"{"proxy":{"httpRedirct":false}}"#,
                "proxy.httpRedirct",
                "httpRedirct",
                Some("httpRedirect"),
            ),
            (
                r#"{"tunnel":{"domian":"app.lpm.llc"}}"#,
                "tunnel.domian",
                "domian",
                Some("domain"),
            ),
            (
                r#"{"check":{"engin":"tsgo"}}"#,
                "check.engin",
                "engin",
                Some("engine"),
            ),
        ];
        for (input, expected_path, expected_key, expected_suggestion) in cases {
            let err = parse_lpm_json_inner(input, None, None)
                .expect_err(&format!("expected unknown key error for {input}"));
            match err {
                ConfigReadError::UnknownKey {
                    path,
                    key,
                    did_you_mean,
                } => {
                    assert_eq!(path, expected_path, "input: {input}");
                    assert_eq!(key, expected_key, "input: {input}");
                    assert_eq!(
                        did_you_mean.as_deref(),
                        expected_suggestion,
                        "input: {input}"
                    );
                }
                other => panic!("expected UnknownKey for {input}, got {other:?}"),
            }
        }

        let valid = parse_lpm_json(
            r#"{
                "remoteCache": { "x-note": 1, "env": { "x-tag": 2 } },
                "proxy": { "x-proxy": true },
                "tunnel": { "x-tunnel": "ok" },
                "check": { "x-check": "ok" }
            }"#,
        )
        .expect("x-* extension keys must be accepted inside nested config blocks");
        assert!(valid.remote_cache.is_some());
    }

    #[test]
    fn parse_lpm_json_preserves_backticks_and_omits_unrelated_suggestions_for_short_keys() {
        let backtick_err =
            parse_lpm_json_inner(r#"{"tasks":{"build":{"bad`key":true}}}"#, None, None)
                .expect_err("backtick unknown key must fail");
        match backtick_err {
            ConfigReadError::UnknownKey {
                path,
                key,
                did_you_mean,
            } => {
                assert_eq!(path, "tasks.build.bad`key");
                assert_eq!(key, "bad`key");
                assert_eq!(did_you_mean, None);
            }
            other => panic!("expected UnknownKey, got {other:?}"),
        }

        for short_key in ["foo", "xyz", "ab"] {
            let input = format!(r#"{{"{short_key}":true}}"#);
            let err = parse_lpm_json_inner(&input, None, None).expect_err("short unknown key");
            match err {
                ConfigReadError::UnknownKey {
                    key, did_you_mean, ..
                } => {
                    assert_eq!(key, short_key);
                    assert_eq!(
                        did_you_mean, None,
                        "short unrelated key {short_key:?} must not falsely suggest a short known key"
                    );
                }
                other => panic!("expected UnknownKey, got {other:?}"),
            }
        }
    }

    #[test]
    fn workspace_member_partial_remote_cache_inherits_root_env_include_and_allow_secrets() {
        let root_cfg = parse_lpm_json(
            r#"{
                "remoteCache": {
                    "enabled": true,
                    "provider": "vercel",
                    "env": {
                        "include": ["PUBLIC_*"],
                        "allowSecrets": true
                    }
                }
            }"#,
        )
        .unwrap();
        let member_cfg = parse_lpm_json(
            r#"{
                "remoteCache": {
                    "team": "web"
                }
            }"#,
        )
        .unwrap();
        let merged = inherit_workspace_root_tasks(
            Path::new("/ws"),
            &root_cfg,
            Some(member_cfg),
            &HashMap::new(),
        )
        .expect("merged config");
        let remote = merged.remote_cache.expect("remoteCache");
        assert!(remote.enabled);
        assert_eq!(remote.provider, RemoteCacheProvider::Vercel);
        assert_eq!(remote.team.as_deref(), Some("web"));
        assert_eq!(remote.env.include, vec!["PUBLIC_*".to_string()]);
        assert!(remote.env.allow_secrets);
        assert!(remote.env.root_policy.is_some());
    }

    #[test]
    fn generated_schema_allows_x_extensions_in_strict_blocks() {
        let schema = generate_schema();
        assert!(schema["patternProperties"]["^x-"].is_object());
        for def in [
            "TaskConfig",
            "ServiceConfig",
            "StructuredEnvDefinition",
            "RemoteCacheConfig",
            "RemoteCacheEnvConfig",
            "ProxyConfig",
            "TunnelConfig",
            "CheckConfig",
            "CertBlock",
            "PublishConfig",
            "LpmPublishConfig",
            "NpmPublishConfig",
            "GithubPublishConfig",
            "GitlabPublishConfig",
        ] {
            assert!(
                schema["$defs"][def]["patternProperties"]["^x-"].is_object(),
                "expected patternProperties ^x- on $defs.{def}"
            );
        }
    }

    #[test]
    fn parse_lpm_json_rejects_unknown_keys_in_cert_and_publish_blocks_and_allows_x_extensions() {
        let cases = [
            (
                r#"{"cert":{"allowPublicDNS":true}}"#,
                "cert.allowPublicDNS",
                "allowPublicDNS",
                Some("allowPublicDns"),
            ),
            (
                r#"{"publish":{"regisries":["npm"]}}"#,
                "publish.regisries",
                "regisries",
                Some("registries"),
            ),
            (
                r#"{"publish":{"lpm":{"nmae":"@lpm.dev/a.b"}}}"#,
                "publish.lpm.nmae",
                "nmae",
                Some("name"),
            ),
            (
                r#"{"publish":{"npm":{"otpRequred":true}}}"#,
                "publish.npm.otpRequred",
                "otpRequred",
                Some("otpRequired"),
            ),
            (
                r#"{"publish":{"github":{"acess":"public"}}}"#,
                "publish.github.acess",
                "acess",
                Some("access"),
            ),
            (
                r#"{"publish":{"gitlab":{"projctId":"42"}}}"#,
                "publish.gitlab.projctId",
                "projctId",
                Some("projectId"),
            ),
        ];
        for (input, expected_path, expected_key, expected_suggestion) in cases {
            let err = parse_lpm_json_inner(input, None, None)
                .expect_err(&format!("expected unknown key error for {input}"));
            match err {
                ConfigReadError::UnknownKey {
                    path,
                    key,
                    did_you_mean,
                } => {
                    assert_eq!(path, expected_path, "input: {input}");
                    assert_eq!(key, expected_key, "input: {input}");
                    assert_eq!(
                        did_you_mean.as_deref(),
                        expected_suggestion,
                        "input: {input}"
                    );
                }
                other => panic!("expected UnknownKey for {input}, got {other:?}"),
            }
        }

        let valid = parse_lpm_json(
            r#"{
                "cert": { "x-ca": "internal", "allowPublicDns": false },
                "publish": {
                    "x-release": true,
                    "lpm": { "x-lpm": 1 },
                    "npm": { "x-npm": 2, "otpRequired": true },
                    "github": { "x-gh": 3 },
                    "gitlab": { "x-gl": 4, "projectId": "123" }
                }
            }"#,
        )
        .expect("x-* extension keys must be accepted inside cert and publish blocks");
        assert!(valid.cert.is_some());
        let publish = valid.publish.expect("publish config");
        assert_eq!(publish.registries, vec!["lpm".to_string()]);
        assert_eq!(publish.npm.unwrap().otp_required, Some(true));
        assert_eq!(publish.gitlab.unwrap().project_id.as_deref(), Some("123"));
    }
}
