use super::prelude::*;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const COMMITTED_MANIFEST_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedApprovalScope {
    pub explicit_cli_opt_in: bool,
    pub expected_manifest_hash: Option<String>,
    pub managed_policy_allowed: bool,
    pub locked_integrities: Arc<HashSet<(String, String, String)>>,
    pub locked_packages: Option<Arc<HashSet<(String, String)>>>,
    /// When `Some`, the workspace-wide manifest hash was already validated
    /// upfront across root + all declared members; maps each canonical project
    /// directory to its upfront-validated `manifest_hash` so member validation
    /// still rejects mid-install manifest mutations.
    pub prevalidated_workspace_dirs: Option<Arc<HashMap<PathBuf, String>>>,
}

pub fn validate_committed_entry_against_locked_packages(
    entry: &CommittedApprovalEntry,
    locked_packages: Option<&HashSet<(String, String)>>,
    locked_integrities: &HashSet<(String, String, String)>,
    refusal_suffix: Option<&str>,
) -> Result<(), LpmError> {
    let is_locked = match locked_packages {
        Some(pkgs) => pkgs.contains(&(entry.name.clone(), entry.version.clone())),
        None => locked_integrities
            .iter()
            .any(|(name, version, _)| name == &entry.name && version == &entry.version),
    };
    if is_locked
        && !locked_integrities.contains(&(
            entry.name.clone(),
            entry.version.clone(),
            entry.integrity.clone(),
        ))
    {
        let suffix = refusal_suffix.map(|s| format!("; {s}")).unwrap_or_default();
        return Err(LpmError::Config(format!(
            "committed script approval `{}` (integrity `{}`) does not match the locked integrity in `lpm.lock`{suffix}",
            entry.key, entry.integrity
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommittedApprovalEntry {
    pub key: String,
    pub name: String,
    pub version: String,
    pub integrity: String,
    pub script_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommittedApprovalsSummary {
    pub manifest_hash: String,
    pub entries: Vec<CommittedApprovalEntry>,
}

tokio::task_local! {
    static SCOPED_COMMITTED_APPROVALS: CommittedApprovalScope;
}

pub async fn scope_committed_approval_options<F>(
    scope: CommittedApprovalScope,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    SCOPED_COMMITTED_APPROVALS.scope(scope, future).await
}

pub fn current_committed_approval_scope() -> Option<CommittedApprovalScope> {
    SCOPED_COMMITTED_APPROVALS.try_with(Clone::clone).ok()
}

pub fn managed_policy_trusts_committed_approvals() -> Result<Option<bool>, LpmError> {
    Ok(load_managed_policy()?.and_then(|policy| policy.trust_committed_approvals))
}

pub fn normalize_manifest_hash(raw: &str) -> Result<String, LpmError> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .or_else(|| trimmed.strip_prefix("sha256-"))
        .or_else(|| trimmed.strip_prefix("SHA256-"))
        .unwrap_or(trimmed);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(LpmError::Config(format!(
            "invalid `--trust-manifest-hash` value `{raw}`: expected 64 hex characters (optionally prefixed with `sha256:`)"
        )));
    }
    Ok(format!("sha256:{}", hex_part.to_ascii_lowercase()))
}

fn parse_strict_committed_key(key: &str) -> Option<(&str, &str)> {
    let coordinate = match key.split_once('#') {
        Some((coord, artifact_id)) if !artifact_id.trim().is_empty() => coord,
        Some(_) => return None,
        None => key,
    };
    let (name, version) = coordinate.rsplit_once('@')?;
    if name.is_empty() || version.is_empty() || name.ends_with('/') {
        return None;
    }
    if version == "*"
        || version.contains('*')
        || version.chars().any(char::is_whitespace)
        || version.starts_with('^')
        || version.starts_with('~')
        || version.starts_with('>')
        || version.starts_with('<')
        || version.contains('|')
    {
        return None;
    }
    if lpm_semver::Version::parse(version).is_err() {
        return None;
    }
    Some((name, version))
}

fn is_valid_script_hash(raw: &str) -> bool {
    let Some(hex_part) = raw.strip_prefix("sha256-") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_strict_entry(
    key: &str,
    entry: &crate::trust_snapshot::SnapshotEntry,
) -> Result<CommittedApprovalEntry, LpmError> {
    let Some((name, version)) = parse_strict_committed_key(key) else {
        return Err(LpmError::Config(format!(
            "committed script approval `{key}` is not pinned to an exact version (`name@version`); \
             legacy bare-name or range entries cannot be trusted portably. Re-approve with `lpm approve-scripts` to generate strict hash-pinned bindings."
        )));
    };
    let Some(integrity) = entry.integrity.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Err(LpmError::Config(format!(
            "committed script approval `{key}` is missing a tarball SRI `integrity` hash and cannot be trusted portably"
        )));
    };
    let parsed_sri = lpm_common::Integrity::parse(integrity).map_err(|err| {
        LpmError::Config(format!(
            "committed script approval `{key}` has an invalid `integrity` hash `{integrity}`: {err}"
        ))
    })?;
    if matches!(
        parsed_sri.algorithm,
        lpm_common::integrity::HashAlgorithm::Sha1
    ) {
        return Err(LpmError::Config(format!(
            "committed script approval `{key}` uses weak `sha1` integrity `{integrity}`; portable committed approvals require `sha256`, `sha384`, or `sha512`"
        )));
    }
    let Some(script_hash) = entry
        .script_hash
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    else {
        return Err(LpmError::Config(format!(
            "committed script approval `{key}` is missing a `scriptHash` and cannot be trusted portably"
        )));
    };
    if !is_valid_script_hash(script_hash) {
        return Err(LpmError::Config(format!(
            "committed script approval `{key}` has an invalid `scriptHash` `{script_hash}` (expected `sha256-<64-lowercase-hex>`)"
        )));
    }
    Ok(CommittedApprovalEntry {
        key: key.to_string(),
        name: name.to_string(),
        version: version.to_string(),
        integrity: integrity.to_string(),
        script_hash: script_hash.to_string(),
    })
}

#[derive(Serialize)]
struct CanonicalCommittedManifest<'a> {
    schema_version: u32,
    trusted_dependencies: BTreeMap<&'a str, CanonicalCommittedEntry<'a>>,
}

#[derive(Serialize)]
struct CanonicalWorkspaceCommittedManifest<'a> {
    schema_version: u32,
    importers: BTreeMap<&'a str, BTreeMap<&'a str, CanonicalCommittedEntry<'a>>>,
}

#[derive(Serialize)]
struct CanonicalCommittedEntry<'a> {
    integrity: &'a str,
    #[serde(rename = "scriptHash")]
    script_hash: &'a str,
}

pub fn canonical_committed_approvals_hash(
    bindings: &BTreeMap<String, crate::trust_snapshot::SnapshotEntry>,
) -> Result<String, LpmError> {
    let mut entries = Vec::with_capacity(bindings.len());
    for (key, entry) in bindings {
        entries.push(validate_strict_entry(key, entry)?);
    }
    Ok(hash_committed_entries(&entries))
}

fn hash_committed_entries(entries: &[CommittedApprovalEntry]) -> String {
    let mut map = BTreeMap::new();
    for entry in entries {
        map.insert(
            entry.key.as_str(),
            CanonicalCommittedEntry {
                integrity: entry.integrity.as_str(),
                script_hash: entry.script_hash.as_str(),
            },
        );
    }
    let payload = CanonicalCommittedManifest {
        schema_version: COMMITTED_MANIFEST_SCHEMA_VERSION,
        trusted_dependencies: map,
    };
    let bytes = serde_json::to_vec(&payload).expect("canonical committed manifest serializes");
    format!("sha256:{}", hex::encode(Sha256::digest(&bytes)))
}

fn hash_workspace_committed_entries(
    importers: &BTreeMap<String, Vec<CommittedApprovalEntry>>,
) -> String {
    // When only the root (".") has entries, keep the single-project manifest
    // hash identical so single-package and root-only workspace repos share one format.
    let non_root_has_entries = importers
        .iter()
        .any(|(rel, entries)| rel != "." && !entries.is_empty());
    if !non_root_has_entries {
        let root_entries = importers.get(".").map_or(&[][..], Vec::as_slice);
        return hash_committed_entries(root_entries);
    }

    let mut canonical_importers: BTreeMap<&str, BTreeMap<&str, CanonicalCommittedEntry<'_>>> =
        BTreeMap::new();
    for (rel, entries) in importers {
        if entries.is_empty() {
            continue;
        }
        let mut map = BTreeMap::new();
        for entry in entries {
            map.insert(
                entry.key.as_str(),
                CanonicalCommittedEntry {
                    integrity: entry.integrity.as_str(),
                    script_hash: entry.script_hash.as_str(),
                },
            );
        }
        canonical_importers.insert(rel.as_str(), map);
    }
    let payload = CanonicalWorkspaceCommittedManifest {
        schema_version: COMMITTED_MANIFEST_SCHEMA_VERSION,
        importers: canonical_importers,
    };
    let bytes =
        serde_json::to_vec(&payload).expect("canonical workspace committed manifest serializes");
    format!("sha256:{}", hex::encode(Sha256::digest(&bytes)))
}

pub(super) fn all_entries_strictly_hash_pinned(current: &ApprovedProjectPolicyState) -> bool {
    !current.trusted_dependencies.is_empty()
        && current.trusted_scopes.is_empty()
        && current.capability_request_hash.is_none()
        && current
            .trusted_dependencies
            .iter()
            .all(|(key, entry)| validate_strict_entry(key, entry).is_ok())
}

pub fn inspect_project_committed_approvals(
    project_dir: &Path,
) -> Result<CommittedApprovalsSummary, LpmError> {
    let current = current_project_policy_state(project_dir)?;
    if !current.trusted_scopes.is_empty() {
        return Err(LpmError::Config(
            "`lpm.scripts.trustedScopes` wildcard approvals are not hash-pinned and cannot be synced or trusted portably"
                .to_string(),
        ));
    }
    if current.capability_request_hash.is_some() {
        return Err(LpmError::Config(
            "widened `lpm.scripts` capabilities are not eligible for portable committed approvals; approve them explicitly with `lpm security unlock --scope capability-widen`"
                .to_string(),
        ));
    }
    let mut entries = Vec::with_capacity(current.trusted_dependencies.len());
    for (key, entry) in &current.trusted_dependencies {
        entries.push(validate_strict_entry(key, entry)?);
    }
    let manifest_hash = hash_committed_entries(&entries);
    Ok(CommittedApprovalsSummary {
        manifest_hash,
        entries,
    })
}

pub fn inspect_workspace_committed_approvals(
    root_dir: &Path,
    member_dirs: &[(String, PathBuf)],
) -> Result<
    (
        CommittedApprovalsSummary,
        Vec<(PathBuf, CommittedApprovalsSummary)>,
    ),
    LpmError,
> {
    let mut importers: BTreeMap<String, Vec<CommittedApprovalEntry>> = BTreeMap::new();
    let mut all_entries = Vec::new();
    let mut per_dir = Vec::new();

    let mut targets: Vec<(String, PathBuf)> = Vec::with_capacity(member_dirs.len() + 1);
    targets.push((".".to_string(), root_dir.to_path_buf()));
    targets.extend(member_dirs.iter().cloned());

    for (rel, dir) in targets {
        let summary = inspect_project_committed_approvals(&dir)?;
        all_entries.extend(summary.entries.iter().cloned());
        importers.insert(rel, summary.entries.clone());
        if !summary.entries.is_empty() {
            per_dir.push((dir, summary));
        }
    }

    let manifest_hash = hash_workspace_committed_entries(&importers);
    Ok((
        CommittedApprovalsSummary {
            manifest_hash,
            entries: all_entries,
        },
        per_dir,
    ))
}

pub fn validate_committed_approvals_for_scope(
    project_dir: &Path,
    scope: &CommittedApprovalScope,
) -> Result<CommittedApprovalsSummary, LpmError> {
    let current = current_project_policy_state(project_dir)?;
    validate_committed_approvals_state_for_scope(project_dir, &current, scope)
}

pub fn validate_workspace_committed_approvals_for_scope(
    root_dir: &Path,
    member_dirs: &[(String, PathBuf)],
    scope: &mut CommittedApprovalScope,
) -> Result<CommittedApprovalsSummary, LpmError> {
    if let Some(policy) = load_managed_policy()?
        && policy.trust_committed_approvals == Some(false)
    {
        return Err(managed_policy_error(
            Path::new(&policy.status.path),
            format!(
                "forbids portable committed approvals (`{} = false`)",
                lpm_common::key_storage::TRUST_COMMITTED_APPROVALS_POLICY_KEY
            ),
        ));
    }

    let mut importers: BTreeMap<String, Vec<CommittedApprovalEntry>> = BTreeMap::new();
    let mut all_entries = Vec::new();
    let mut validated_dirs = HashMap::new();

    let mut targets: Vec<(String, PathBuf)> = Vec::with_capacity(member_dirs.len() + 1);
    targets.push((".".to_string(), root_dir.to_path_buf()));
    targets.extend(member_dirs.iter().cloned());

    let mut per_dir_scope = scope.clone();
    per_dir_scope.expected_manifest_hash = None;
    per_dir_scope.prevalidated_workspace_dirs = None;

    for (rel, dir) in &targets {
        let current = current_project_policy_state(dir)?;
        let summary = validate_committed_approvals_state_for_scope(dir, &current, &per_dir_scope)?;
        let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
        validated_dirs.insert(canon, summary.manifest_hash.clone());
        all_entries.extend(summary.entries.iter().cloned());
        importers.insert(rel.clone(), summary.entries);
    }

    let manifest_hash = hash_workspace_committed_entries(&importers);
    if let Some(expected) = &scope.expected_manifest_hash
        && *expected != manifest_hash
    {
        return Err(LpmError::Config(format!(
            "committed approval manifest hash mismatch: expected `{expected}`, computed `{manifest_hash}`"
        )));
    }

    scope.prevalidated_workspace_dirs = Some(Arc::new(validated_dirs));
    Ok(CommittedApprovalsSummary {
        manifest_hash,
        entries: all_entries,
    })
}

pub(super) fn validate_committed_approvals_state_for_scope(
    project_dir: &Path,
    current: &ApprovedProjectPolicyState,
    scope: &CommittedApprovalScope,
) -> Result<CommittedApprovalsSummary, LpmError> {
    if let Some(policy) = load_managed_policy()?
        && policy.trust_committed_approvals == Some(false)
    {
        return Err(managed_policy_error(
            Path::new(&policy.status.path),
            format!(
                "forbids portable committed approvals (`{} = false`)",
                lpm_common::key_storage::TRUST_COMMITTED_APPROVALS_POLICY_KEY
            ),
        ));
    }

    if !scope.explicit_cli_opt_in && !scope.managed_policy_allowed {
        return Err(LpmError::Config(
            "committed script approvals are not enabled for this invocation".to_string(),
        ));
    }

    if !scope.managed_policy_allowed && super::signed_store::is_workstation_security_initialized()?
    {
        let approved = load_approved_project_policy_state(project_dir)?;
        let required_scopes = project_policy_required_scopes(current, &approved);
        let already_unlocked = required_scopes.is_empty()
            || has_active_project_unlock(ApprovalScope::TrustBulkApprove, project_dir, None, &[])?;
        if !already_unlocked {
            return Err(approval_required_error(
                "`--trust-committed-approvals` is blocked on an initialized workstation because local signed security state already exists. \
                 Run `lpm approve-scripts --sync-committed` to review and ratify committed approvals locally, or unlock `trust-bulk-approve` explicitly.",
                vec![ApprovalScope::TrustBulkApprove.as_str().to_string()],
                Some(canonical_project_root(project_dir)),
                Some("lpm approve-scripts --sync-committed".to_string()),
            ));
        }
    }

    if !current.trusted_scopes.is_empty() {
        return Err(LpmError::Config(
            "`lpm.scripts.trustedScopes` wildcard approvals cannot be trusted via `--trust-committed-approvals`; only strict hash-pinned `lpm.trustedDependencies` entries are portable"
                .to_string(),
        ));
    }
    if current.capability_request_hash.is_some() {
        return Err(LpmError::Config(
            "widened `lpm.scripts` capabilities cannot be trusted via `--trust-committed-approvals`"
                .to_string(),
        ));
    }

    let mut entries = Vec::with_capacity(current.trusted_dependencies.len());
    for (key, entry) in &current.trusted_dependencies {
        let validated = validate_strict_entry(key, entry)?;
        validate_committed_entry_against_locked_packages(
            &validated,
            scope.locked_packages.as_deref(),
            &scope.locked_integrities,
            Some("refusing `--trust-committed-approvals`"),
        )?;
        entries.push(validated);
    }

    let manifest_hash = hash_committed_entries(&entries);
    let prevalidated_dir_hash = scope.prevalidated_workspace_dirs.as_ref().and_then(|dirs| {
        let canon =
            std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
        dirs.get(&canon)
    });
    if let Some(expected_member_hash) = prevalidated_dir_hash {
        if *expected_member_hash != manifest_hash {
            return Err(LpmError::Config(format!(
                "committed approval manifest hash mismatch for {}: expected `{expected_member_hash}`, computed `{manifest_hash}`",
                project_dir.display()
            )));
        }
    } else if let Some(expected) = &scope.expected_manifest_hash
        && *expected != manifest_hash
    {
        return Err(LpmError::Config(format!(
            "committed approval manifest hash mismatch: expected `{expected}`, computed `{manifest_hash}`"
        )));
    }

    Ok(CommittedApprovalsSummary {
        manifest_hash,
        entries,
    })
}

pub(super) fn try_authorize_committed_approvals_for_project(
    project_dir: &Path,
    current: &ApprovedProjectPolicyState,
    already_locally_approved: bool,
) -> Result<bool, LpmError> {
    let Some(scope) = current_committed_approval_scope() else {
        return Ok(false);
    };
    if !scope.explicit_cli_opt_in && scope.managed_policy_allowed {
        // When only managed policy enables committed approvals (no explicit CLI
        // flag), preserve existing local approvals and fall back cleanly to the
        // standard gate if the project uses non-portable forms (e.g. trustedScopes).
        if already_locally_approved {
            return Ok(false);
        }
        return match validate_committed_approvals_state_for_scope(project_dir, current, &scope) {
            Ok(_) => Ok(true),
            Err(LpmError::Config(_)) => Ok(false),
            Err(err) => Err(err),
        };
    }
    validate_committed_approvals_state_for_scope(project_dir, current, &scope)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_approval::ensure_project_policy_authorized;
    use crate::security_approval::test_support::with_test_env;

    const VALID_SRI: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    const VALID_SCRIPT_HASH: &str =
        "sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn write_strict_manifest(dir: &Path) {
        std::fs::write(
            dir.join("package.json"),
            format!(
                r#"{{
  "name": "ci-demo",
  "version": "1.0.0",
  "lpm": {{
    "trustedDependencies": {{
      "native-addon@1.2.3": {{
        "integrity": "{VALID_SRI}",
        "scriptHash": "{VALID_SCRIPT_HASH}"
      }}
    }}
  }}
}}"#
            ),
        )
        .unwrap();
    }

    fn matching_scope(expected_hash: Option<String>) -> CommittedApprovalScope {
        let mut locked = HashSet::new();
        locked.insert((
            "native-addon".to_string(),
            "1.2.3".to_string(),
            VALID_SRI.to_string(),
        ));
        CommittedApprovalScope {
            explicit_cli_opt_in: true,
            expected_manifest_hash: expected_hash,
            managed_policy_allowed: false,
            locked_integrities: Arc::new(locked),
            locked_packages: None,
            prevalidated_workspace_dirs: None,
        }
    }

    #[test]
    fn clean_ci_runner_accepts_strict_hash_pinned_committed_approvals_matching_lockfile_and_hash() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        write_strict_manifest(&project);

        with_test_env(temp.path(), || {
            let summary = inspect_project_committed_approvals(&project).unwrap();
            assert_eq!(summary.entries.len(), 1);
            assert!(summary.manifest_hash.starts_with("sha256:"));

            let scope = matching_scope(Some(summary.manifest_hash.clone()));
            let validated = validate_committed_approvals_for_scope(&project, &scope).unwrap();
            assert_eq!(validated.manifest_hash, summary.manifest_hash);
            assert!(
                !super::super::signed_store::is_workstation_security_initialized().unwrap(),
                "clean CI runner validation must not create workstation signed state"
            );
        });
    }

    #[test]
    fn committed_approvals_reject_manifest_hash_mismatch_and_lockfile_sri_mismatch() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        write_strict_manifest(&project);

        with_test_env(temp.path(), || {
            let wrong_hash = format!("sha256:{}", "f".repeat(64));
            let err =
                validate_committed_approvals_for_scope(&project, &matching_scope(Some(wrong_hash)))
                    .unwrap_err();
            assert!(err.to_string().contains("manifest hash mismatch"));

            let wrong_sri = "sha512-AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ==";
            let mut wrong_sri_scope = matching_scope(None);
            wrong_sri_scope.locked_integrities = Arc::new(HashSet::from([(
                "native-addon".to_string(),
                "1.2.3".to_string(),
                wrong_sri.to_string(),
            )]));
            let err =
                validate_committed_approvals_for_scope(&project, &wrong_sri_scope).unwrap_err();
            assert!(
                err.to_string()
                    .contains("does not match the locked integrity")
            );
        });
    }

    #[test]
    fn committed_approvals_reject_legacy_bare_names_wildcards_sha1_and_trusted_scopes() {
        let temp = tempfile::tempdir().unwrap();
        let legacy_proj = temp.path().join("legacy");
        std::fs::create_dir_all(&legacy_proj).unwrap();
        std::fs::write(
            legacy_proj.join("package.json"),
            r#"{"name":"legacy","version":"1.0.0","lpm":{"trustedDependencies":["esbuild"]}}"#,
        )
        .unwrap();

        let star_proj = temp.path().join("star");
        std::fs::create_dir_all(&star_proj).unwrap();
        std::fs::write(
            star_proj.join("package.json"),
            format!(
                r#"{{"name":"star","version":"1.0.0","lpm":{{"trustedDependencies":{{"esbuild@*":{{"integrity":"{VALID_SRI}","scriptHash":"{VALID_SCRIPT_HASH}"}}}}}}}}"#
            ),
        )
        .unwrap();

        let sha1_proj = temp.path().join("sha1");
        std::fs::create_dir_all(&sha1_proj).unwrap();
        std::fs::write(
            sha1_proj.join("package.json"),
            format!(
                r#"{{"name":"sha1","version":"1.0.0","lpm":{{"trustedDependencies":{{"esbuild@1.0.0":{{"integrity":"sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=","scriptHash":"{VALID_SCRIPT_HASH}"}}}}}}}}"#
            ),
        )
        .unwrap();

        let scope_proj = temp.path().join("scoped");
        std::fs::create_dir_all(&scope_proj).unwrap();
        std::fs::write(
            scope_proj.join("package.json"),
            r#"{"name":"scoped","version":"1.0.0","lpm":{"scripts":{"trustedScopes":["@org/*"]}}}"#,
        )
        .unwrap();

        with_test_env(temp.path(), || {
            let err = validate_committed_approvals_for_scope(&legacy_proj, &matching_scope(None))
                .unwrap_err();
            assert!(err.to_string().contains("not pinned to an exact version"));

            let err = validate_committed_approvals_for_scope(&star_proj, &matching_scope(None))
                .unwrap_err();
            assert!(err.to_string().contains("not pinned to an exact version"));

            let err = validate_committed_approvals_for_scope(&sha1_proj, &matching_scope(None))
                .unwrap_err();
            assert!(err.to_string().contains("weak `sha1`"));

            let err = validate_committed_approvals_for_scope(&scope_proj, &matching_scope(None))
                .unwrap_err();
            assert!(err.to_string().contains("trustedScopes"));
        });
    }

    #[test]
    fn committed_approvals_are_blocked_on_initialized_workstations_without_unlock() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        write_strict_manifest(&project);

        with_test_env(temp.path(), || {
            persist_authorized_posture(&AuthorizedPosture::default()).unwrap();

            let err = validate_committed_approvals_for_scope(&project, &matching_scope(None))
                .unwrap_err();
            assert_eq!(err.error_code(), "security_approval_required");
            assert!(err.to_string().contains("initialized workstation"));
        });
    }

    #[test]
    fn denied_audit_entry_alone_does_not_block_clean_runner_committed_approvals() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        write_strict_manifest(&project);

        with_test_env(temp.path(), || {
            // A prior denied run writes audit.jsonl, but creates no approval-bearing files.
            let _ = ensure_project_policy_authorized(&project, true, ApprovalSource::ProjectConfig);
            assert!(
                !super::super::signed_store::is_workstation_security_initialized().unwrap(),
                "audit.jsonl alone must not mark a clean runner as an initialized workstation"
            );
            validate_committed_approvals_for_scope(&project, &matching_scope(None)).unwrap();
        });
    }

    #[test]
    fn workspace_prevalidation_rejects_mid_install_member_manifest_mutation() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("ws");
        let member_a = root.join("packages/a");
        std::fs::create_dir_all(&member_a).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        write_strict_manifest(&member_a);

        let second_sri = "sha512-AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ==";
        let mut locked = HashSet::new();
        locked.insert((
            "native-addon".to_string(),
            "1.2.3".to_string(),
            VALID_SRI.to_string(),
        ));
        locked.insert((
            "other-addon".to_string(),
            "2.0.0".to_string(),
            second_sri.to_string(),
        ));

        with_test_env(temp.path(), || {
            let members = vec![("packages/a".to_string(), member_a.clone())];
            let (ws_summary, _) = inspect_workspace_committed_approvals(&root, &members).unwrap();
            let mut scope = CommittedApprovalScope {
                explicit_cli_opt_in: true,
                expected_manifest_hash: Some(ws_summary.manifest_hash),
                managed_policy_allowed: false,
                locked_integrities: Arc::new(locked),
                locked_packages: None,
                prevalidated_workspace_dirs: None,
            };
            validate_workspace_committed_approvals_for_scope(&root, &members, &mut scope).unwrap();

            // Unchanged member passes per-member validation under workspace scope.
            validate_committed_approvals_for_scope(&member_a, &scope).unwrap();

            // Mutating member_a's package.json after upfront validation (even to another
            // lockfile-matching strict entry) must be rejected by per-dir manifest hash check.
            std::fs::write(
                member_a.join("package.json"),
                format!(
                    r#"{{
  "name": "ci-demo",
  "version": "1.0.0",
  "lpm": {{
    "trustedDependencies": {{
      "native-addon@1.2.3": {{
        "integrity": "{VALID_SRI}",
        "scriptHash": "{VALID_SCRIPT_HASH}"
      }},
      "other-addon@2.0.0": {{
        "integrity": "{second_sri}",
        "scriptHash": "{VALID_SCRIPT_HASH}"
      }}
    }}
  }}
}}"#
                ),
            )
            .unwrap();
            let err = validate_committed_approvals_for_scope(&member_a, &scope).unwrap_err();
            assert!(
                err.to_string().contains("manifest hash mismatch"),
                "expected per-dir manifest hash mismatch after mid-install edit, got: {err}"
            );
        });
    }

    #[test]
    fn preflight_strict_committed_approvals_rejects_unapproved_second_member_without_persisting_first()
     {
        let temp = tempfile::tempdir().unwrap();
        let member_a = temp.path().join("packages/a");
        let member_b = temp.path().join("packages/b");
        std::fs::create_dir_all(&member_a).unwrap();
        std::fs::create_dir_all(&member_b).unwrap();
        write_strict_manifest(&member_a);
        write_strict_manifest(&member_b);

        // Unlock member_a only; member_b has no active unlock.
        with_test_env(temp.path(), || {
            crate::security_approval::unlock_scopes_command(
                "trust-bulk-approve",
                &[ApprovalScope::TrustBulkApprove],
                &member_a,
                UnlockTtl::from_secs(300).unwrap(),
                true,
                None,
                &[],
            )
            .unwrap();
        });

        // Unattended (--json, no interactive native approval) preflight passes member_a
        // and rejects member_b before any approval state is persisted.
        let _unattended =
            crate::security_approval::test_support::test_env_answering(temp.path(), None);
        let summary_a = inspect_project_committed_approvals(&member_a).unwrap();
        let summary_b = inspect_project_committed_approvals(&member_b).unwrap();

        crate::security_approval::preflight_strict_committed_project_approvals(
            &member_a,
            &summary_a,
            true,
            false,
            ApprovalSource::CliFlag,
        )
        .expect("unlocked member_a passes preflight");
        let err = crate::security_approval::preflight_strict_committed_project_approvals(
            &member_b,
            &summary_b,
            true,
            false,
            ApprovalSource::CliFlag,
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");

        // Neither member_a nor member_b should have persisted project approvals.
        let approved_a = load_approved_project_policy_state(&member_a).unwrap();
        let approved_b = load_approved_project_policy_state(&member_b).unwrap();
        assert!(
            approved_a.trusted_dependencies.is_empty(),
            "preflight must not persist approvals for earlier members before all members pass"
        );
        assert!(approved_b.trusted_dependencies.is_empty());
    }

    #[test]
    fn committed_approvals_allow_stale_unlocked_versions_and_reject_locked_sri_mismatch() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let old_sri = "sha512-AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ==";
        let wrong_sri = "sha512-AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg==";
        std::fs::write(
            project.join("package.json"),
            format!(
                r#"{{
  "name": "ci-demo",
  "version": "1.0.0",
  "lpm": {{
    "trustedDependencies": {{
      "native-addon@1.0.0": {{
        "integrity": "{old_sri}",
        "scriptHash": "{VALID_SCRIPT_HASH}"
      }},
      "native-addon@1.2.3": {{
        "integrity": "{VALID_SRI}",
        "scriptHash": "{VALID_SCRIPT_HASH}"
      }}
    }}
  }}
}}"#
            ),
        )
        .unwrap();

        with_test_env(temp.path(), || {
            let summary = inspect_project_committed_approvals(&project).unwrap();
            let scope = matching_scope(Some(summary.manifest_hash.clone()));
            let validated = validate_committed_approvals_for_scope(&project, &scope)
                .expect("stale old-version approval not in lpm.lock must not block CI");
            assert_eq!(validated.manifest_hash, summary.manifest_hash);

            // Tampered SRI for the locked version must still fail closed.
            let mut tampered_scope = matching_scope(None);
            tampered_scope.locked_integrities = Arc::new(HashSet::from([(
                "native-addon".to_string(),
                "1.2.3".to_string(),
                wrong_sri.to_string(),
            )]));
            let err = validate_committed_approvals_for_scope(&project, &tampered_scope)
                .expect_err("mismatched integrity for a locked package must fail closed");
            assert!(
                err.to_string().contains("native-addon@1.2.3"),
                "error must name the mismatched locked entry, got: {err}"
            );
        });
    }

    #[test]
    fn committed_approvals_reject_non_exact_or_malformed_versions_even_when_stale() {
        for bad_key in [
            "react@1.x",
            "react@latest",
            "react@1",
            "react@bad_version",
            "react@^1.0.0",
        ] {
            let temp = tempfile::tempdir().unwrap();
            let project = temp.path().join("project");
            std::fs::create_dir_all(&project).unwrap();
            std::fs::write(
                project.join("package.json"),
                format!(
                    r#"{{
  "name": "ci-invalid-version",
  "version": "1.0.0",
  "lpm": {{
    "trustedDependencies": {{
      "{bad_key}": {{
        "integrity": "{VALID_SRI}",
        "scriptHash": "{VALID_SCRIPT_HASH}"
      }}
    }}
  }}
}}"#
                ),
            )
            .unwrap();
            with_test_env(temp.path(), || {
                let err = inspect_project_committed_approvals(&project)
                    .expect_err("non-exact or malformed version must be rejected even if stale");
                assert!(
                    err.to_string().contains(bad_key),
                    "error must name `{bad_key}`, got: {err}"
                );
            });
        }
    }
}
