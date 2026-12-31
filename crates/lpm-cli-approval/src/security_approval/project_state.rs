use super::prelude::*;

/// Where the approved state of the project at `root` is kept.
fn project_policy_state_path(root: &ProjectRoot) -> Result<PathBuf, LpmError> {
    let id = hex::encode(Sha256::digest(root.storage_key().as_bytes()));
    Ok(approved_projects_dir()?.join(format!("{id}.json")))
}

fn read_project_trusted_dependencies(
    project_dir: &Path,
) -> Result<lpm_workspace::TrustedDependencies, LpmError> {
    let pkg_json_path = project_dir.join("package.json");
    if !pkg_json_path.exists() {
        return Ok(lpm_workspace::TrustedDependencies::default());
    }
    let pkg = lpm_workspace::read_package_json(&pkg_json_path)
        .map_err(|e| LpmError::PackageJson(format!("failed to read package.json: {e}")))?;
    Ok(pkg
        .lpm
        .map(|lpm| lpm.trusted_dependencies)
        .unwrap_or_default())
}

fn trusted_dependencies_snapshot(
    trusted: &lpm_workspace::TrustedDependencies,
) -> BTreeMap<String, crate::trust_snapshot::SnapshotEntry> {
    crate::trust_snapshot::TrustSnapshot::capture_current(trusted).bindings
}

fn current_trusted_scopes(project_dir: &Path) -> Result<BTreeSet<String>, LpmError> {
    Ok(
        lpm_cli_config::script_policy_config::ScriptPolicyConfig::try_from_package_json(
            project_dir,
        )?
        .trusted_scopes
        .into_iter()
        .collect(),
    )
}

pub fn authorized_capability_user_bound() -> crate::capability::UserBound {
    // Raw `[sandbox.limits]` in `~/.lpm/config.toml` is only a proposal layer.
    // Until LPM has an authenticated write path for capability ceilings, runtime
    // capability enforcement must fail closed rather than trust hand-edited user config.
    crate::capability::UserBound::default()
}

fn current_capability_request_hash(project_dir: &Path) -> Result<Option<String>, LpmError> {
    let user_bound = authorized_capability_user_bound();
    let capability_set =
        crate::capability::CapabilitySet::from_project(&project_dir.join("package.json"))
            .map_err(|e| LpmError::PackageJson(format!("{e}")))?;
    Ok(if capability_set.loosens_beyond(&user_bound) {
        Some(capability_set.canonical_hash())
    } else {
        None
    })
}

pub(super) fn current_project_policy_state(
    project_dir: &Path,
) -> Result<ApprovedProjectPolicyState, LpmError> {
    let trusted = read_project_trusted_dependencies(project_dir)?;
    candidate_project_policy_state(project_dir, &trusted)
}

pub(super) fn candidate_project_policy_state(
    project_dir: &Path,
    trusted: &lpm_workspace::TrustedDependencies,
) -> Result<ApprovedProjectPolicyState, LpmError> {
    let mut trusted_scopes: Vec<_> = current_trusted_scopes(project_dir)?.into_iter().collect();
    trusted_scopes.sort();
    Ok(ApprovedProjectPolicyState {
        schema_version: APPROVED_PROJECT_STATE_SCHEMA_VERSION,
        updated_at: Timestamp::now(),
        project_root: canonical_project_root(project_dir),
        trusted_dependencies: trusted_dependencies_snapshot(trusted),
        trusted_scopes,
        capability_request_hash: current_capability_request_hash(project_dir)?,
    })
}

pub(super) fn candidate_project_scope_policy_state(
    project_dir: &Path,
    trusted_scopes: &[String],
) -> Result<ApprovedProjectPolicyState, LpmError> {
    let trusted = read_project_trusted_dependencies(project_dir)?;
    let mut state = candidate_project_policy_state(project_dir, &trusted)?;
    state.trusted_scopes = trusted_scopes
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(state)
}

pub(super) fn load_approved_project_policy_state(
    project_dir: &Path,
) -> Result<ApprovedProjectPolicyState, LpmError> {
    let root = ProjectRoot::of(project_dir);
    let Some(mut state) =
        read_signed_json::<ApprovedProjectPolicyState>(&project_policy_state_path(&root)?)?
    else {
        return Ok(ApprovedProjectPolicyState {
            schema_version: APPROVED_PROJECT_STATE_SCHEMA_VERSION,
            updated_at: Timestamp::now(),
            project_root: root.as_str().to_owned(),
            trusted_dependencies: BTreeMap::new(),
            trusted_scopes: Vec::new(),
            capability_request_hash: None,
        });
    };
    // A state saved while roots kept the verbatim prefix names the same
    // project, so it compares equal to an unchanged one and isn't rewritten.
    if root.names(&state.project_root) {
        state.project_root = root.as_str().to_owned();
    }
    Ok(state)
}

pub(super) fn persist_project_policy_state(
    project_dir: &Path,
    state: &ApprovedProjectPolicyState,
) -> Result<(), LpmError> {
    let root = ProjectRoot::of(project_dir);
    let mut normalized = state.clone();
    normalized.schema_version = APPROVED_PROJECT_STATE_SCHEMA_VERSION;
    normalized.updated_at = Timestamp::now();
    normalized.project_root = root.as_str().to_owned();
    normalized.trusted_scopes.sort();
    normalized.trusted_scopes.dedup();
    write_signed_json(&project_policy_state_path(&root)?, &normalized)
}

/// Raw snapshot of a project's persisted policy approval file so multi-member
/// workspace commits can restore prior approval state on failure.
pub struct ProjectPolicyStateSnapshot {
    path: PathBuf,
    raw_bytes: Option<Vec<u8>>,
}

impl ProjectPolicyStateSnapshot {
    pub fn capture(project_dir: &Path) -> Result<Self, LpmError> {
        let root = ProjectRoot::of(project_dir);
        let path = project_policy_state_path(&root)?;
        let raw_bytes =
            match lpm_common::read_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
                Ok(bytes) => Some(bytes),
                Err(lpm_common::BoundedReadError::NotFound { .. }) => None,
                Err(lpm_common::BoundedReadError::Io { source, .. }) => {
                    return Err(LpmError::Io(source));
                }
                Err(err) => return Err(LpmError::Config(err.to_string())),
            };
        Ok(Self { path, raw_bytes })
    }

    pub fn restore(self) -> Result<(), LpmError> {
        match self.raw_bytes {
            Some(bytes) => lpm_common::write_file_atomic_with_options(
                &self.path,
                bytes,
                lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
            )
            .map_err(LpmError::Io),
            None => match std::fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(LpmError::Io(err)),
            },
        }
    }
}

pub(super) fn current_global_trust_state(
    root: &lpm_common::LpmRoot,
) -> Result<ApprovedGlobalTrustState, LpmError> {
    let trust = lpm_global::trusted_deps::read_for(root)?;
    Ok(candidate_global_trust_state(&trust))
}

pub(super) fn candidate_global_trust_state(
    trust: &lpm_global::GlobalTrustedDependencies,
) -> ApprovedGlobalTrustState {
    ApprovedGlobalTrustState {
        schema_version: APPROVED_GLOBAL_TRUST_STATE_SCHEMA_VERSION,
        updated_at: Timestamp::now(),
        trusted_dependencies: trust.trusted.clone(),
    }
}

pub(super) fn load_approved_global_trust_state() -> Result<ApprovedGlobalTrustState, LpmError> {
    Ok(
        read_signed_json(&approved_global_trust_path()?)?.unwrap_or(ApprovedGlobalTrustState {
            schema_version: APPROVED_GLOBAL_TRUST_STATE_SCHEMA_VERSION,
            updated_at: Timestamp::now(),
            trusted_dependencies: BTreeMap::new(),
        }),
    )
}

pub(super) fn persist_global_trust_state(state: &ApprovedGlobalTrustState) -> Result<(), LpmError> {
    let mut normalized = state.clone();
    normalized.schema_version = APPROVED_GLOBAL_TRUST_STATE_SCHEMA_VERSION;
    normalized.updated_at = Timestamp::now();
    write_signed_json(&approved_global_trust_path()?, &normalized)
}

fn trusted_dependencies_widened(
    current: &BTreeMap<String, crate::trust_snapshot::SnapshotEntry>,
    approved: &BTreeMap<String, crate::trust_snapshot::SnapshotEntry>,
) -> bool {
    current
        .iter()
        .any(|(key, value)| approved.get(key) != Some(value))
}

fn trusted_scopes_widened(current: &[String], approved: &[String]) -> bool {
    let approved_set: BTreeSet<_> = approved.iter().map(String::as_str).collect();
    current
        .iter()
        .any(|scope| !approved_set.contains(scope.as_str()))
}

fn capability_request_widened(current: Option<&String>, approved: Option<&String>) -> bool {
    match current {
        Some(hash) => approved != Some(hash),
        None => false,
    }
}

pub(super) fn project_policy_required_scopes(
    current: &ApprovedProjectPolicyState,
    approved: &ApprovedProjectPolicyState,
) -> Vec<ApprovalScope> {
    let mut scopes = Vec::new();
    if trusted_dependencies_widened(
        &current.trusted_dependencies,
        &approved.trusted_dependencies,
    ) {
        scopes.push(ApprovalScope::TrustBulkApprove);
    }
    if trusted_scopes_widened(&current.trusted_scopes, &approved.trusted_scopes) {
        scopes.push(ApprovalScope::TrustScopeWiden);
    }
    if capability_request_widened(
        current.capability_request_hash.as_ref(),
        approved.capability_request_hash.as_ref(),
    ) {
        scopes.push(ApprovalScope::CapabilityWiden);
    }
    scopes
}

pub(super) fn same_project_policy_shape(
    current: &ApprovedProjectPolicyState,
    approved: &ApprovedProjectPolicyState,
) -> bool {
    current.project_root == approved.project_root
        && current.trusted_dependencies == approved.trusted_dependencies
        && current.trusted_scopes == approved.trusted_scopes
        && current.capability_request_hash == approved.capability_request_hash
}

pub(super) fn global_trust_widened(
    current: &BTreeMap<String, lpm_global::TrustedDependencyBinding>,
    approved: &BTreeMap<String, lpm_global::TrustedDependencyBinding>,
) -> bool {
    current
        .iter()
        .any(|(key, value)| approved.get(key) != Some(value))
}

pub(super) fn unlock_grant_covers_packages(grant: &UnlockGrant, packages: &[String]) -> bool {
    let requested_packages = normalized_packages(packages);
    match (grant.packages.is_empty(), requested_packages.is_empty()) {
        (true, _) => true,
        (false, true) => false,
        (false, false) => {
            let granted: BTreeSet<_> = grant.packages.iter().map(String::as_str).collect();
            requested_packages
                .iter()
                .all(|package| granted.contains(package.as_str()))
        }
    }
}

pub(super) fn same_global_trust_shape(
    current: &ApprovedGlobalTrustState,
    approved: &ApprovedGlobalTrustState,
) -> bool {
    current.trusted_dependencies == approved.trusted_dependencies
}

#[cfg(all(test, unix))]
mod snapshot_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn project_policy_state_snapshot_restore_preserves_0600_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy-state.json");
        lpm_common::write_file_atomic_with_options(
            &path,
            b"{\"before\":true}",
            lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
        )
        .unwrap();
        let snapshot = ProjectPolicyStateSnapshot {
            path: path.clone(),
            raw_bytes: Some(std::fs::read(&path).unwrap()),
        };
        std::fs::write(&path, b"{\"after\":true}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        snapshot.restore().unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"{\"before\":true}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "restored signed policy state file must keep 0600 permissions"
        );
    }
}
