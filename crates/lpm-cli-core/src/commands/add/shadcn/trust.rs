//! Tiered `${ENV_VAR}` trust and approval for `components.json > registries`.
//!
//! Approvals are stored only in gitignored local state
//! (`.lpm/trusted-registry-env.json`, mode `0o600` on Unix) or passed
//! explicitly via `--allow-registry-env <HOST:ENV_VAR>`. Approval is never read
//! from committed project files, and `LPM_*` variables are refused for
//! non-`lpm.dev` hosts.

use super::schema::validate_env_var_name;
use lpm_common::LpmError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const TRUST_FILE_NAME: &str = "trusted-registry-env.json";
const TRUST_SCHEMA_VERSION: u32 = 1;

/// Parsed `--allow-registry-env <HOST:ENV_VAR>` grant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AllowRegistryEnv {
    pub host: String,
    pub env_var: String,
}

impl AllowRegistryEnv {
    pub fn parse(raw: &str) -> Result<Self, LpmError> {
        let Some((raw_host, raw_var)) = raw.rsplit_once(':') else {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: format!(
                    "invalid --allow-registry-env value '{}'; expected <host>:<ENV_VAR> (for example, ui.acme.com:ACME_TOKEN)",
                    lpm_common::sanitize_terminal_inline(raw)
                ),
            });
        };
        let host = normalize_host(raw_host);
        if host.is_empty()
            || host.contains('/')
            || host.contains(' ')
            || host.contains('\t')
            || host.contains('@')
        {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: format!(
                    "invalid host in --allow-registry-env '{}'; pass a hostname without scheme or path",
                    lpm_common::sanitize_terminal_inline(raw)
                ),
            });
        }
        let env_var = raw_var.trim();
        validate_env_var_name(env_var).map_err(|reason| LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!("invalid --allow-registry-env variable name: {reason}"),
        })?;
        Ok(Self {
            host,
            env_var: env_var.to_string(),
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustedRegistryEnvStore {
    schema_version: u32,
    #[serde(default)]
    approved: BTreeMap<String, BTreeSet<String>>,
}

/// Manages `${ENV_VAR}` approval and redaction-safe interpolation for one `lpm add` run.
pub struct RegistryEnvTrust {
    project_dir: PathBuf,
    cli_grants: BTreeSet<(String, String)>,
    allowed_lpm_hosts: BTreeSet<String>,
    project_store: TrustedRegistryEnvStore,
    global_approved: BTreeMap<String, BTreeSet<String>>,
    session_approved: BTreeSet<(String, String)>,
    yes: bool,
    json_output: bool,
    is_tty: bool,
    dry_run: bool,
}

impl RegistryEnvTrust {
    pub fn load(
        project_dir: &Path,
        cli_allows: &[AllowRegistryEnv],
        allowed_lpm_hosts: BTreeSet<String>,
        yes: bool,
        json_output: bool,
        is_tty: bool,
        dry_run: bool,
    ) -> Result<Self, LpmError> {
        let cli_grants = cli_allows
            .iter()
            .map(|entry| (entry.host.clone(), entry.env_var.clone()))
            .collect();
        let project_store = load_trust_store(&project_trust_path(project_dir))?;
        let global_approved = global_trust_path()
            .map(|path| load_trust_store(&path))
            .transpose()?
            .map(|store| store.approved)
            .unwrap_or_default();

        Ok(Self {
            project_dir: project_dir.to_path_buf(),
            cli_grants,
            allowed_lpm_hosts,
            project_store,
            global_approved,
            session_approved: BTreeSet::new(),
            yes,
            json_output,
            is_tty,
            dry_run,
        })
    }

    /// Interpolates `${ENV_VAR}` templates in `template` for a registry request
    /// targeting `host`, enforcing `LPM_*` host restrictions and tiered user
    /// approval before reading any environment variable value.
    pub fn interpolate(
        &mut self,
        namespace: &str,
        host: &str,
        location: &str,
        template: &str,
    ) -> Result<String, LpmError> {
        let segments = parse_env_template(template)?;
        if segments
            .iter()
            .all(|seg| matches!(seg, TemplateSegment::Literal(_)))
        {
            return Ok(template.to_string());
        }

        let normalized_host = normalize_host(host);
        let mut rendered = String::with_capacity(template.len());
        for segment in segments {
            match segment {
                TemplateSegment::Literal(lit) => rendered.push_str(lit),
                TemplateSegment::EnvVar(var_name) => {
                    let value =
                        self.resolve_env_var(namespace, &normalized_host, location, var_name)?;
                    rendered.push_str(&value);
                }
            }
        }
        Ok(rendered)
    }

    fn resolve_env_var(
        &mut self,
        namespace: &str,
        host: &str,
        location: &str,
        var_name: &str,
    ) -> Result<String, LpmError> {
        if is_lpm_reserved_env_var(var_name) && !self.is_trusted_lpm_host(host) {
            return Err(LpmError::SourcePackage(format!(
                "refusing to send LPM credential '{var_name}' to non-lpm.dev host '{}'",
                lpm_common::sanitize_terminal_inline(host)
            )));
        }

        let value = std::env::var(var_name).ok().filter(|v| !v.is_empty());
        let Some(value) = value else {
            return Err(LpmError::SourcePackage(format!(
                "shadcn registry '{}' requires environment variable '{var_name}'",
                lpm_common::sanitize_terminal_inline(namespace)
            )));
        };

        if self.is_approved(host, var_name) {
            return Ok(value);
        }

        if !self.is_tty || self.yes || self.json_output {
            return Err(LpmError::SourcePackage(format!(
                "components.json wants to send environment variable '{var_name}' to host '{}' (in {location}), which is not approved; pass `--allow-registry-env {}:{var_name}` or approve interactively",
                lpm_common::sanitize_terminal_inline(host),
                lpm_common::sanitize_terminal_inline(host)
            )));
        }

        let prompt = format!(
            "components.json wants to send environment variable {var_name} to https://{host} (in {location}). Allow for this project?"
        );
        let allowed = cliclack::confirm(prompt)
            .initial_value(false)
            .interact()
            .map_err(crate::prompt::prompt_err)?;
        if !allowed {
            return Err(LpmError::SourcePackage(format!(
                "denied sending environment variable '{var_name}' to host '{}'",
                lpm_common::sanitize_terminal_inline(host)
            )));
        }

        self.session_approved
            .insert((host.to_string(), var_name.to_string()));
        if !self.dry_run {
            self.project_store
                .approved
                .entry(host.to_string())
                .or_default()
                .insert(var_name.to_string());
            save_trust_store(&self.project_dir, &self.project_store)?;
        }
        Ok(value)
    }

    fn is_approved(&self, host: &str, var_name: &str) -> bool {
        let key = (host.to_string(), var_name.to_string());
        self.cli_grants.contains(&key)
            || self.session_approved.contains(&key)
            || self
                .project_store
                .approved
                .get(host)
                .is_some_and(|vars| vars.contains(var_name))
            || self
                .global_approved
                .get(host)
                .is_some_and(|vars| vars.contains(var_name))
    }

    fn is_trusted_lpm_host(&self, host: &str) -> bool {
        host == "lpm.dev" || host.ends_with(".lpm.dev") || self.allowed_lpm_hosts.contains(host)
    }
}

pub fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn is_lpm_reserved_env_var(var_name: &str) -> bool {
    var_name.to_ascii_uppercase().starts_with("LPM_")
}

/// Extracts hostnames configured as custom LPM registries (e.g. `LPM_REGISTRY_URL`).
pub fn configured_lpm_hosts(client_base_url: &str) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    hosts.insert("lpm.dev".to_string());
    if let Ok(parsed) = reqwest::Url::parse(client_base_url)
        && let Some(host) = parsed.host_str()
    {
        hosts.insert(normalize_host(host));
    }
    hosts
}

#[derive(Debug, PartialEq, Eq)]
enum TemplateSegment<'a> {
    Literal(&'a str),
    EnvVar(&'a str),
}

fn parse_env_template(input: &str) -> Result<Vec<TemplateSegment<'_>>, LpmError> {
    let mut segments = Vec::new();
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        if start > 0 {
            segments.push(TemplateSegment::Literal(&rest[..start]));
        }
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            return Err(LpmError::SourcePackage(
                "unclosed '${...}' environment variable placeholder in components.json registry config"
                    .to_string(),
            ));
        };
        let var_name = &after[..end];
        validate_env_var_name(var_name).map_err(|reason| {
            LpmError::SourcePackage(format!(
                "invalid environment variable placeholder in components.json registry config: {reason}"
            ))
        })?;
        segments.push(TemplateSegment::EnvVar(var_name));
        rest = &after[end + 1..];
    }
    if !rest.is_empty() {
        segments.push(TemplateSegment::Literal(rest));
    }
    Ok(segments)
}

pub fn project_trust_path(project_dir: &Path) -> PathBuf {
    project_dir.join(".lpm").join(TRUST_FILE_NAME)
}

fn global_trust_path() -> Option<PathBuf> {
    lpm_common::LpmRoot::from_env()
        .ok()
        .map(|root| root.root().join(TRUST_FILE_NAME))
}

fn load_trust_store(path: &Path) -> Result<TrustedRegistryEnvStore, LpmError> {
    let raw = match lpm_common::read_text_file_capped_nofollow(
        path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(raw) => raw,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            return Ok(TrustedRegistryEnvStore {
                schema_version: TRUST_SCHEMA_VERSION,
                approved: BTreeMap::new(),
            });
        }
        Err(error) => {
            return Err(LpmError::ProjectFile(format!(
                "failed to read trusted registry env store '{}': {error}",
                path.display()
            )));
        }
    };
    let parsed: TrustedRegistryEnvStore = serde_json::from_str(&raw).map_err(|error| {
        LpmError::ProjectFile(format!(
            "failed to parse trusted registry env store '{}': {error}",
            path.display()
        ))
    })?;
    if parsed.schema_version != TRUST_SCHEMA_VERSION {
        return Err(LpmError::ProjectFile(format!(
            "unsupported trusted registry env store schema version {} in '{}'",
            parsed.schema_version,
            path.display()
        )));
    }
    Ok(parsed)
}

fn save_trust_store(project_dir: &Path, store: &TrustedRegistryEnvStore) -> Result<(), LpmError> {
    let canonical_project = project_dir.canonicalize().map_err(LpmError::Io)?;
    let lpm_dir = canonical_project.join(".lpm");
    match std::fs::symlink_metadata(&lpm_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(LpmError::ProjectFile(format!(
                    "refusing to write trusted registry env store: '{}' is not a real directory",
                    lpm_dir.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(&lpm_dir).map_err(LpmError::Io)?;
        }
        Err(error) => return Err(LpmError::Io(error)),
    }
    let canonical_lpm = lpm_dir.canonicalize().map_err(LpmError::Io)?;
    if !canonical_lpm.starts_with(&canonical_project) {
        return Err(LpmError::ProjectFile(format!(
            "refusing to write trusted registry env store outside project root: '{}'",
            lpm_dir.display()
        )));
    }
    let path = canonical_lpm.join(TRUST_FILE_NAME);
    if let Ok(meta) = std::fs::symlink_metadata(&path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(LpmError::ProjectFile(format!(
            "refusing to write trusted registry env store '{}': path is not a regular file",
            path.display()
        )));
    }
    let mut payload = serde_json::to_vec_pretty(store).map_err(|error| {
        LpmError::Internal(format!("serialize trusted registry env store: {error}"))
    })?;
    payload.push(b'\n');

    lpm_common::atomic_write::write_file_atomic_with_options(
        &path,
        &payload,
        lpm_common::AtomicWriteOptions::new()
            .owner_only()
            .sync_file()
            .sync_parent(),
    )
    .map_err(LpmError::Io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_registry_env_parses_and_rejects_malformed_values() {
        let parsed = AllowRegistryEnv::parse("UI.Acme.com:ACME_TOKEN").unwrap();
        assert_eq!(parsed.host, "ui.acme.com");
        assert_eq!(parsed.env_var, "ACME_TOKEN");

        assert!(AllowRegistryEnv::parse("missing_colon").is_err());
        assert!(AllowRegistryEnv::parse("https://ui.acme.com:TOKEN").is_err());
        assert!(AllowRegistryEnv::parse("ui.acme.com:123INVALID").is_err());
        assert!(AllowRegistryEnv::parse(":TOKEN").is_err());
    }

    #[test]
    fn refuses_lpm_env_vars_for_non_lpm_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let grants = vec![AllowRegistryEnv::parse("evil.example:LPM_TOKEN").unwrap()];
        let mut trust = RegistryEnvTrust::load(
            dir.path(),
            &grants,
            configured_lpm_hosts("https://lpm.dev"),
            true,
            false,
            false,
            false,
        )
        .unwrap();

        let err = trust
            .interpolate(
                "@evil",
                "evil.example",
                "Authorization header",
                "Bearer ${LPM_TOKEN}",
            )
            .unwrap_err();
        assert!(err.to_string().contains("non-lpm.dev host"), "{err}");
    }

    #[test]
    fn non_interactive_blocks_unapproved_env_var_and_allows_cli_grant() {
        let _env = crate::test_env::ScopedEnv::set([(
            "TEST_SHADCN_ACME_KEY",
            std::ffi::OsString::from("super-secret-value-123"),
        )]);
        let dir = tempfile::tempdir().unwrap();
        let mut blocked = RegistryEnvTrust::load(
            dir.path(),
            &[],
            configured_lpm_hosts("https://lpm.dev"),
            true,
            false,
            false,
            false,
        )
        .unwrap();
        let err = blocked
            .interpolate(
                "@acme",
                "ui.acme.com",
                "Authorization header",
                "Bearer ${TEST_SHADCN_ACME_KEY}",
            )
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("not approved"), "{msg}");
        assert!(
            !msg.contains("super-secret-value-123"),
            "secret must never appear in error: {msg}"
        );

        let grants = vec![AllowRegistryEnv::parse("ui.acme.com:TEST_SHADCN_ACME_KEY").unwrap()];
        let mut allowed = RegistryEnvTrust::load(
            dir.path(),
            &grants,
            configured_lpm_hosts("https://lpm.dev"),
            true,
            false,
            false,
            false,
        )
        .unwrap();
        let resolved = allowed
            .interpolate(
                "@acme",
                "ui.acme.com",
                "Authorization header",
                "Bearer ${TEST_SHADCN_ACME_KEY}",
            )
            .unwrap();
        assert_eq!(resolved, "Bearer super-secret-value-123");
    }

    #[test]
    fn trust_store_roundtrip_writes_owner_only_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = TrustedRegistryEnvStore {
            schema_version: TRUST_SCHEMA_VERSION,
            approved: BTreeMap::new(),
        };
        store
            .approved
            .entry("ui.acme.com".to_string())
            .or_default()
            .insert("ACME_TOKEN".to_string());
        save_trust_store(dir.path(), &store).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(project_trust_path(dir.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = load_trust_store(&project_trust_path(dir.path())).unwrap();
        assert!(loaded.approved["ui.acme.com"].contains("ACME_TOKEN"));
    }
}
