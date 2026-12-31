use super::prelude::*;

pub(super) fn create_unlock_grant_for_scopes(
    scopes: &[ApprovalScope],
    project_dir: &Path,
    ttl_secs: u64,
    min_release_age_secs: Option<u64>,
    packages: &[String],
) -> UnlockGrant {
    let now = Timestamp::now();
    UnlockGrant {
        schema_version: UNLOCK_SCHEMA_VERSION,
        id: format!("unl_{}", now.unix_nanoseconds()),
        target: UnlockTargetKind::Project,
        project_root: Some(canonical_project_root(project_dir)),
        scopes: normalized_scopes(scopes),
        packages: normalized_packages(packages),
        limits: UnlockLimits {
            min_release_age_secs,
        },
        issued_at: now,
        expires_at: now + lpm_common::timestamp::Duration::seconds(ttl_secs as i64),
        issuer: "user-presence".to_string(),
    }
}

pub(super) fn create_unlock_grant(
    scope: ApprovalScope,
    project_dir: &Path,
    ttl_secs: u64,
    min_release_age_secs: Option<u64>,
    packages: &[String],
) -> UnlockGrant {
    create_unlock_grant_for_scopes(
        &[scope],
        project_dir,
        ttl_secs,
        min_release_age_secs,
        packages,
    )
}

pub(super) fn create_global_unlock_grant_for_scopes(
    scopes: &[ApprovalScope],
    ttl_secs: u64,
    min_release_age_secs: Option<u64>,
    packages: &[String],
) -> UnlockGrant {
    let now = Timestamp::now();
    UnlockGrant {
        schema_version: UNLOCK_SCHEMA_VERSION,
        id: format!("unl_{}", now.unix_nanoseconds()),
        target: UnlockTargetKind::Global,
        project_root: None,
        scopes: normalized_scopes(scopes),
        packages: normalized_packages(packages),
        limits: UnlockLimits {
            min_release_age_secs,
        },
        issued_at: now,
        expires_at: now + lpm_common::timestamp::Duration::seconds(ttl_secs as i64),
        issuer: "user-presence".to_string(),
    }
}

#[cfg(test)]
pub(super) fn create_global_unlock_grant(
    scope: ApprovalScope,
    ttl_secs: u64,
    packages: &[String],
) -> UnlockGrant {
    create_global_unlock_grant_for_scopes(&[scope], ttl_secs, None, packages)
}

pub(super) fn persist_unlock_grant(grant: &UnlockGrant) -> Result<(), LpmError> {
    let _lock = lpm_common::acquire_exclusive_lock(super::paths::unlocks_lock_path()?)?;
    let path = unlocks_dir()?.join(format!("{}.json", grant.id));
    write_signed_json(&path, grant)
}

fn read_active_unlock_entries() -> Result<Vec<StoredUnlockGrant>, LpmError> {
    let dir = unlocks_dir()?;
    if !dir.exists() {
        return Ok(Vec::new());
    }

    let mut grants = Vec::new();
    let now = Timestamp::now();
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        match read_signed_json::<UnlockGrant>(&path) {
            Ok(Some(grant)) if grant.expires_at > now => {
                grants.push(StoredUnlockGrant { path, grant })
            }
            Ok(Some(_expired)) => {
                let _ = std::fs::remove_file(&path);
            }
            Ok(None) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(grants)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static READONLY_UNLOCK_DIR_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
pub fn readonly_unlock_dir_loads() -> usize {
    READONLY_UNLOCK_DIR_LOADS.with(std::cell::Cell::get)
}

fn read_active_unlocks_readonly() -> Result<Vec<UnlockGrant>, LpmError> {
    #[cfg(any(test, feature = "test-support"))]
    READONLY_UNLOCK_DIR_LOADS.with(|count| count.set(count.get() + 1));
    let dir = unlocks_dir()?;
    if !dir.exists() {
        return Ok(Vec::new());
    }

    let mut grants = Vec::new();
    let now = Timestamp::now();
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        match read_signed_json_readonly::<UnlockGrant>(&path) {
            Ok(Some(grant)) if grant.expires_at > now => grants.push(grant),
            Ok(Some(_)) | Ok(None) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(grants)
}

pub(super) fn read_active_unlocks() -> Result<Vec<UnlockGrant>, LpmError> {
    let _lock = lpm_common::acquire_exclusive_lock(super::paths::unlocks_lock_path()?)?;
    Ok(read_active_unlock_entries()?
        .into_iter()
        .map(|entry| entry.grant)
        .collect())
}

pub fn list_active_unlocks() -> Result<Vec<UnlockGrant>, LpmError> {
    let mut grants = read_active_unlocks()?;
    grants.sort_by_key(|left| left.expires_at);
    Ok(grants)
}

pub fn list_active_global_unlocks() -> Result<Vec<UnlockGrant>, LpmError> {
    let mut grants: Vec<_> = read_active_unlocks()?
        .into_iter()
        .filter(|grant| grant.target == UnlockTargetKind::Global)
        .collect();
    grants.sort_by_key(|left| left.expires_at);
    Ok(grants)
}

pub fn list_active_project_unlocks(project_dir: &Path) -> Result<Vec<UnlockGrant>, LpmError> {
    let root = ProjectRoot::of(project_dir);
    let mut grants: Vec<_> = read_active_unlocks()?
        .into_iter()
        .filter(|grant| {
            grant.target == UnlockTargetKind::Project && project_grant_names(grant, &root)
        })
        .collect();
    grants.sort_by_key(|left| left.expires_at);
    Ok(grants)
}

/// Whether a project unlock was granted for the project at `root`.
pub(super) fn project_grant_names(grant: &UnlockGrant, root: &ProjectRoot) -> bool {
    grant
        .project_root
        .as_deref()
        .is_some_and(|saved| root.names(saved))
}

fn grant_matches_lock_request(
    grant: &UnlockGrant,
    target: UnlockTargetKind,
    project_root: Option<&ProjectRoot>,
    scopes: &[ApprovalScope],
    packages: &[String],
) -> bool {
    if grant.target != target {
        return false;
    }
    let same_project = match project_root {
        Some(root) => project_grant_names(grant, root),
        None => grant.project_root.is_none(),
    };
    if target == UnlockTargetKind::Project && !same_project {
        return false;
    }
    if !grant.scopes.iter().any(|scope| scopes.contains(scope)) {
        return false;
    }
    packages.is_empty() || grant.packages == packages
}

fn revoke_unlocks(
    selector: &str,
    target: UnlockTargetKind,
    project_root: Option<&Path>,
    scopes: &[ApprovalScope],
    packages: &[String],
    source: ApprovalSource,
) -> Result<Vec<UnlockRevocation>, LpmError> {
    let requested_scopes = normalized_scopes(scopes);
    if requested_scopes.is_empty() {
        return Err(LpmError::Internal(
            "at least one unlock scope is required".into(),
        ));
    }

    let requested_packages = normalized_packages(packages);
    let _lock = lpm_common::acquire_exclusive_lock(super::paths::unlocks_lock_path()?)?;
    let project_root = project_root.map(ProjectRoot::of);
    let mut revocations = Vec::new();

    for entry in read_active_unlock_entries()? {
        if !grant_matches_lock_request(
            &entry.grant,
            target,
            project_root.as_ref(),
            &requested_scopes,
            &requested_packages,
        ) {
            continue;
        }

        let revoked_scopes: Vec<_> = entry
            .grant
            .scopes
            .iter()
            .copied()
            .filter(|scope| requested_scopes.contains(scope))
            .collect();
        let remaining_scopes: Vec<_> = entry
            .grant
            .scopes
            .iter()
            .copied()
            .filter(|scope| !requested_scopes.contains(scope))
            .collect();
        let revoked_scopes = normalized_scopes(&revoked_scopes);
        let remaining_scopes = normalized_scopes(&remaining_scopes);

        // A grant saved with the verbatim root is recorded, and kept, under
        // the root as it is written now.
        let grant_root = match (&project_root, entry.grant.target) {
            (Some(root), UnlockTargetKind::Project) => Some(root.as_str().to_owned()),
            _ => entry.grant.project_root.clone(),
        };
        if remaining_scopes.is_empty() {
            std::fs::remove_file(&entry.path)?;
        } else {
            let mut updated = entry.grant.clone();
            updated.scopes = remaining_scopes.clone();
            updated.project_root.clone_from(&grant_root);
            write_signed_json(&entry.path, &updated)?;
        }

        let mut audit = AuditRecord::new("unlock-revoked", true, scope_names(&revoked_scopes))
            .packages(entry.grant.packages.clone())
            .source(source)
            .unlock_id(entry.grant.id.clone());
        if let Some(root) = grant_root.clone() {
            audit = audit.project_root(root);
        }
        let detail = if remaining_scopes.is_empty() {
            format!("temporary unlock revoked for {selector}")
        } else {
            format!(
                "temporary unlock narrowed for {selector}; remaining scopes: {}",
                format_scope_list(&remaining_scopes)
            )
        };
        record_audit_event(audit.detail(detail));

        revocations.push(UnlockRevocation {
            id: entry.grant.id,
            target: entry.grant.target,
            project_root: grant_root,
            revoked_scopes,
            remaining_scopes,
            packages: entry.grant.packages,
            expires_at: entry.grant.expires_at,
        });
    }

    Ok(revocations)
}

pub fn lock_project_scopes_command(
    selector: &str,
    scopes: &[ApprovalScope],
    project_dir: &Path,
    packages: &[String],
) -> Result<Vec<UnlockRevocation>, LpmError> {
    revoke_unlocks(
        selector,
        UnlockTargetKind::Project,
        Some(project_dir),
        scopes,
        packages,
        ApprovalSource::SecurityCommand,
    )
}

pub fn lock_global_scopes_command(
    selector: &str,
    scopes: &[ApprovalScope],
    packages: &[String],
) -> Result<Vec<UnlockRevocation>, LpmError> {
    revoke_unlocks(
        selector,
        UnlockTargetKind::Global,
        None,
        scopes,
        packages,
        ApprovalSource::SecurityCommand,
    )
}

pub(super) fn revoke_project_policy_unlocks(
    selector: &str,
    project_dir: &Path,
    scopes: &[ApprovalScope],
    source: ApprovalSource,
) -> Result<Vec<UnlockRevocation>, LpmError> {
    revoke_unlocks(
        selector,
        UnlockTargetKind::Project,
        Some(project_dir),
        scopes,
        &[],
        source,
    )
}

fn grant_covers_scope(grant: &UnlockGrant, scope: ApprovalScope) -> bool {
    grant.scopes.contains(&scope)
        || (scope == ApprovalScope::SandboxDefault
            && grant.scopes.contains(&ApprovalScope::SandboxNone))
}

fn is_bidi_or_zero_width_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn sanitize_prompt_segment(raw: &str, max_chars: usize) -> String {
    let stripped: String = raw
        .chars()
        .filter(|&ch| !is_bidi_or_zero_width_format(ch))
        .collect();
    let inline = lpm_common::sanitize_terminal_inline(&stripped);
    let mut cleaned = String::with_capacity(inline.len().min(max_chars + 3));
    let mut prev_space = false;
    for ch in inline.chars() {
        let mapped = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if !prev_space && !cleaned.is_empty() {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(mapped);
            prev_space = false;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let take = max_chars.saturating_sub(3);
    let prefix: String = trimmed.chars().take(take).collect();
    format!("{prefix}...")
}

fn format_prompt_packages_for_dialog(packages: &[String]) -> String {
    let normalized = normalized_packages(packages);
    if normalized.is_empty() {
        return "any package".to_string();
    }
    const MAX_SHOWN: usize = 3;
    let shown: Vec<String> = normalized
        .iter()
        .take(MAX_SHOWN)
        .map(|pkg| sanitize_prompt_segment(pkg, 48))
        .collect();
    if normalized.len() > MAX_SHOWN {
        format!(
            "{} (+{} more)",
            shown.join(", "),
            normalized.len() - MAX_SHOWN
        )
    } else {
        shown.join(", ")
    }
}

fn format_prompt_packages_for_terminal(packages: &[String]) -> String {
    let normalized = normalized_packages(packages);
    if normalized.is_empty() {
        return "any package".to_string();
    }
    normalized
        .iter()
        .map(|pkg| sanitize_prompt_segment(pkg, 96))
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_prompt_project(project_dir: &Path) -> (String, String) {
    let canonical = canonical_project_root(project_dir);
    let folder = Path::new(&canonical)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or(&canonical);
    (
        sanitize_prompt_segment(folder, 48),
        sanitize_prompt_segment(&canonical, 120),
    )
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(super) struct UnlockPromptMessages {
    pub terminal_warning: String,
    pub native_prompt: String,
}

fn format_cooldown_age_qualifier(
    is_cooldown_bypass: bool,
    min_release_age_secs: Option<u64>,
) -> Option<String> {
    if !is_cooldown_bypass {
        return None;
    }
    match min_release_age_secs {
        Some(secs) if secs > 0 => Some(format!(
            "(min release age {})",
            format_min_release_age_arg(secs)
        )),
        _ => Some("(min release age 0s / unrestricted)".to_string()),
    }
}

pub(super) fn build_unlock_prompt_messages(
    action: &str,
    target: UnlockTargetKind,
    project_dir: Option<&Path>,
    packages: &[String],
    ttl_secs: Option<u64>,
) -> UnlockPromptMessages {
    build_unlock_prompt_messages_with_min_age(
        action,
        target,
        project_dir,
        packages,
        ttl_secs,
        action == ApprovalScope::CooldownBypass.as_str(),
        None,
    )
}

pub(super) fn build_unlock_prompt_messages_with_min_age(
    action: &str,
    target: UnlockTargetKind,
    project_dir: Option<&Path>,
    packages: &[String],
    ttl_secs: Option<u64>,
    is_cooldown_bypass: bool,
    min_release_age_secs: Option<u64>,
) -> UnlockPromptMessages {
    let action = sanitize_prompt_segment(action, 64);
    let action_label = match format_cooldown_age_qualifier(is_cooldown_bypass, min_release_age_secs)
    {
        Some(qualifier) => format!("{action} {qualifier}"),
        None => action,
    };
    let terminal_pkgs = format_prompt_packages_for_terminal(packages);
    let dialog_pkgs = format_prompt_packages_for_dialog(packages);
    let duration = ttl_secs.map(format_unlock_duration);

    match (target, project_dir, duration) {
        (UnlockTargetKind::Project, Some(dir), Some(dur)) => {
            let (folder, path) = format_prompt_project(dir);
            UnlockPromptMessages {
                terminal_warning: format!(
                    "{action_label} will be allowed for {terminal_pkgs} in {folder} ({path}) for {dur} if you approve."
                ),
                native_prompt: format!(
                    "Approve {action_label} for {dialog_pkgs} in {folder} for {dur}?"
                ),
            }
        }
        (UnlockTargetKind::Project, Some(dir), None) => {
            let (folder, path) = format_prompt_project(dir);
            UnlockPromptMessages {
                terminal_warning: format!(
                    "{action_label} will be allowed for {terminal_pkgs} in {folder} ({path}) for this install if you approve."
                ),
                native_prompt: format!(
                    "Approve {action_label} for {dialog_pkgs} in {folder} for this install?"
                ),
            }
        }
        (_, _, Some(dur)) => UnlockPromptMessages {
            terminal_warning: format!(
                "{action_label} will be allowed globally for {terminal_pkgs} for {dur} if you approve."
            ),
            native_prompt: format!("Approve {action_label} globally for {dialog_pkgs} for {dur}?"),
        },
        (_, _, None) => UnlockPromptMessages {
            terminal_warning: format!(
                "{action_label} will be allowed globally for {terminal_pkgs} for this global install if you approve."
            ),
            native_prompt: format!(
                "Approve {action_label} globally for {dialog_pkgs} for this global install?"
            ),
        },
    }
}

fn grant_covers_min_release_age(
    grant: &UnlockGrant,
    scope: ApprovalScope,
    min_release_age_secs: Option<u64>,
) -> bool {
    if scope == ApprovalScope::CooldownBypass {
        match (min_release_age_secs, grant.limits.min_release_age_secs) {
            (Some(requested_secs), Some(limit)) => requested_secs >= limit,
            (None, Some(limit)) => limit == 0,
            _ => true,
        }
    } else {
        match (min_release_age_secs, grant.limits.min_release_age_secs) {
            (Some(requested_secs), Some(limit)) => requested_secs >= limit,
            _ => true,
        }
    }
}

pub(super) fn find_active_project_unlock(
    scope: ApprovalScope,
    project_dir: &Path,
    min_release_age_secs: Option<u64>,
    packages: &[String],
) -> Result<Option<UnlockGrant>, LpmError> {
    let root = ProjectRoot::of(project_dir);
    for grant in read_active_unlocks()? {
        if grant.target != UnlockTargetKind::Project {
            continue;
        }
        if !project_grant_names(&grant, &root) {
            continue;
        }
        if !grant_covers_scope(&grant, scope) {
            continue;
        }
        if !grant_covers_min_release_age(&grant, scope, min_release_age_secs) {
            continue;
        }
        if !unlock_grant_covers_packages(&grant, packages) {
            continue;
        }
        return Ok(Some(grant));
    }
    Ok(None)
}

pub fn has_active_project_unlock(
    scope: ApprovalScope,
    project_dir: &Path,
    min_release_age_secs: Option<u64>,
    packages: &[String],
) -> Result<bool, LpmError> {
    Ok(find_active_project_unlock(scope, project_dir, min_release_age_secs, packages)?.is_some())
}

/// Verified snapshot of active unlock grants loaded once for read-only
/// workspace preflight checks. Matching checks `expires_at > Timestamp::now()`
/// live on every call without re-reading or re-verifying grant files on disk.
#[derive(Debug, Clone)]
pub struct ReadonlyUnlockSnapshot {
    grants: Vec<UnlockGrant>,
}

impl ReadonlyUnlockSnapshot {
    pub fn has_active_project_unlock(
        &self,
        scope: ApprovalScope,
        project_dir: Option<&Path>,
        min_release_age_secs: Option<u64>,
        packages: &[String],
    ) -> bool {
        let now = Timestamp::now();
        let is_global = project_dir.is_none_or(project_dir_is_global_install);
        if is_global {
            return self.grants.iter().any(|grant| {
                grant.expires_at > now
                    && grant.target == UnlockTargetKind::Global
                    && grant_covers_scope(grant, scope)
                    && grant_covers_min_release_age(grant, scope, min_release_age_secs)
                    && unlock_grant_covers_packages(grant, packages)
            });
        }
        let root = ProjectRoot::of(project_dir.expect("checked non-global project_dir"));
        self.grants.iter().any(|grant| {
            grant.expires_at > now
                && grant.target == UnlockTargetKind::Project
                && project_grant_names(grant, &root)
                && grant_covers_scope(grant, scope)
                && grant_covers_min_release_age(grant, scope, min_release_age_secs)
                && unlock_grant_covers_packages(grant, packages)
        })
    }
}

pub fn load_active_unlocks_readonly() -> Result<ReadonlyUnlockSnapshot, LpmError> {
    Ok(ReadonlyUnlockSnapshot {
        grants: read_active_unlocks_readonly()?,
    })
}

/// Strictly read-only unlock check for preflight freshness paths: never takes
/// exclusive locks, never prunes expired grant files, never prompts, and never
/// appends audit events.
pub fn has_active_project_unlock_readonly(
    scope: ApprovalScope,
    project_dir: Option<&Path>,
    min_release_age_secs: Option<u64>,
    packages: &[String],
) -> Result<bool, LpmError> {
    Ok(load_active_unlocks_readonly()?.has_active_project_unlock(
        scope,
        project_dir,
        min_release_age_secs,
        packages,
    ))
}

pub(super) fn find_active_global_unlock(
    scope: ApprovalScope,
    min_release_age_secs: Option<u64>,
    packages: &[String],
) -> Result<Option<UnlockGrant>, LpmError> {
    for grant in read_active_unlocks()? {
        if grant.target != UnlockTargetKind::Global {
            continue;
        }
        if !grant_covers_scope(&grant, scope) {
            continue;
        }
        if !grant_covers_min_release_age(&grant, scope, min_release_age_secs) {
            continue;
        }
        if !unlock_grant_covers_packages(&grant, packages) {
            continue;
        }
        return Ok(Some(grant));
    }
    Ok(None)
}

pub(super) fn prompt_for_unlock(
    scope: ApprovalScope,
    project_dir: &Path,
    ttl_secs: u64,
    min_release_age_secs: Option<u64>,
    packages: &[String],
    message: &str,
) -> Result<(), LpmError> {
    let messages = build_unlock_prompt_messages_with_min_age(
        scope.as_str(),
        UnlockTargetKind::Project,
        Some(project_dir),
        packages,
        Some(ttl_secs),
        scope == ApprovalScope::CooldownBypass,
        min_release_age_secs,
    );
    lpm_cli_ui::output::warn(message);
    lpm_cli_ui::output::warn(&messages.terminal_warning);
    let confirmed = request_native_approval(&messages.native_prompt)?;

    if !confirmed {
        record_audit_event(
            AuditRecord::new("guarded-attempt", false, vec![scope.as_str().to_string()])
                .project_root(canonical_project_root(project_dir))
                .packages(packages.to_vec())
                .source(ApprovalSource::CliFlag)
                .detail(format!("user declined {}", scope.as_str())),
        );
        return Err(approval_required_error(
            format!("{} requires explicit approval", scope.as_str()),
            vec![scope.as_str().to_string()],
            Some(canonical_project_root(project_dir)),
            suggested_unlock_command_for_request(&UnlockRetryRequest {
                selector: scope.as_str(),
                target: UnlockTargetKind::Project,
                project_dir: Some(project_dir),
                ttl_secs,
                min_release_age_secs: min_release_age_secs.filter(|&secs| secs > 0),
                packages,
            }),
        ));
    }

    let grant = create_unlock_grant(scope, project_dir, ttl_secs, min_release_age_secs, packages);
    persist_unlock_grant(&grant)?;
    record_audit_event(
        AuditRecord::new("unlock-granted", true, vec![scope.as_str().to_string()])
            .project_root(canonical_project_root(project_dir))
            .packages(packages.to_vec())
            .source(ApprovalSource::CliFlag)
            .unlock_id(grant.id)
            .detail(format!("temporary unlock granted for {}", scope.as_str())),
    );
    lpm_cli_ui::output::success(&format!(
        "Approved {} for this project for {}.",
        scope.as_str(),
        format_unlock_duration(ttl_secs),
    ));
    Ok(())
}

pub fn approve_project_runtime_override(
    scope: ApprovalScope,
    project_dir: &Path,
    json_output: bool,
    source: ApprovalSource,
    message: &str,
    packages: &[String],
) -> Result<(), LpmError> {
    if let Some(policy) = load_managed_policy()?
        && let Some(err) = managed_policy_blocks_scope_direct(&policy, scope)
    {
        return Err(err);
    }

    let target = if project_dir_is_global_install(project_dir) {
        UnlockTargetKind::Global
    } else {
        UnlockTargetKind::Project
    };

    let required_min_release_age = (scope == ApprovalScope::CooldownBypass).then_some(0);
    if has_active_project_unlock_readonly(
        scope,
        Some(project_dir),
        required_min_release_age,
        packages,
    )? {
        return Ok(());
    }

    if !matches!(source, ApprovalSource::CliFlag | ApprovalSource::EnvVar)
        || is_automation(json_output)
    {
        return Err(runtime_override_approval_required(
            scope,
            target,
            project_dir,
            packages,
        ));
    }

    let messages = build_unlock_prompt_messages(
        scope.as_str(),
        target,
        (target == UnlockTargetKind::Project).then_some(project_dir),
        packages,
        None,
    );
    lpm_cli_ui::output::warn(message);
    lpm_cli_ui::output::warn(&messages.terminal_warning);
    let confirmed = request_native_approval(&messages.native_prompt)?;
    if !confirmed {
        return Err(runtime_override_approval_required(
            scope,
            target,
            project_dir,
            packages,
        ));
    }

    let target_label = if target == UnlockTargetKind::Global {
        "this global install"
    } else {
        "this install"
    };
    lpm_cli_ui::output::success(&format!("Approved {} for {target_label}.", scope.as_str(),));
    Ok(())
}

fn runtime_override_approval_required(
    scope: ApprovalScope,
    target: UnlockTargetKind,
    project_dir: &Path,
    packages: &[String],
) -> LpmError {
    let project_root = if target == UnlockTargetKind::Global {
        None
    } else {
        Some(canonical_project_root(project_dir))
    };
    approval_required_error(
        format!("{} requires explicit approval", scope.as_str()),
        vec![scope.as_str().to_string()],
        project_root,
        Some(suggested_unlock_command(scope.as_str(), target, packages)),
    )
}

pub fn ensure_project_unlock(
    scope: ApprovalScope,
    project_dir: &Path,
    json_output: bool,
    source: ApprovalSource,
    message: &str,
    min_release_age_secs: Option<u64>,
    packages: &[String],
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    if let Some(err) = managed_policy_blocks_unlock_request(&effective, scope, min_release_age_secs)
    {
        record_audit_event(
            AuditRecord::new("guarded-attempt", false, vec![scope.as_str().to_string()])
                .project_root(canonical_project_root(project_dir))
                .packages(packages.to_vec())
                .source(source)
                .detail(message),
        );
        return Err(err);
    }
    if project_dir_is_global_install(project_dir) {
        return ensure_global_unlock_with_min_age(
            scope,
            json_output,
            source,
            message,
            min_release_age_secs,
            packages,
        );
    }
    if let Some(grant) =
        find_active_project_unlock(scope, project_dir, min_release_age_secs, packages)?
    {
        record_audit_event(
            AuditRecord::new("guarded-attempt", true, vec![scope.as_str().to_string()])
                .project_root(canonical_project_root(project_dir))
                .packages(packages.to_vec())
                .source(source)
                .unlock_id(grant.id)
                .detail(message),
        );
        return Ok(());
    }

    if matches!(source, ApprovalSource::CliFlag | ApprovalSource::EnvVar)
        && !is_automation(json_output)
    {
        return prompt_for_unlock(
            scope,
            project_dir,
            DEFAULT_UNLOCK_TTL_SECS,
            min_release_age_secs,
            packages,
            message,
        );
    }

    record_audit_event(
        AuditRecord::new("guarded-attempt", false, vec![scope.as_str().to_string()])
            .project_root(canonical_project_root(project_dir))
            .packages(packages.to_vec())
            .source(source)
            .detail(message),
    );
    let suggested_min_age = if scope == ApprovalScope::CooldownBypass
        && effective
            .managed_floors
            .minimum_release_age_secs
            .is_some_and(|managed| managed > 0)
    {
        min_release_age_secs.filter(|&secs| secs > 0)
    } else {
        None
    };
    Err(approval_required_error(
        format!("{} requires explicit approval", scope.as_str()),
        vec![scope.as_str().to_string()],
        Some(canonical_project_root(project_dir)),
        Some(suggested_unlock_command_with_min_age(
            scope.as_str(),
            UnlockTargetKind::Project,
            suggested_min_age,
            packages,
        )),
    ))
}

/// The approval [`ensure_project_unlock`] would stop a run for, or `None`
/// where an unlock already covers it. It asks nobody and records nothing,
/// so a preview can name what the run itself will need.
pub fn project_unlock_a_run_needs(
    scope: ApprovalScope,
    project_dir: &Path,
) -> Result<Option<lpm_common::SecurityApprovalRequiredErrorContext>, LpmError> {
    let effective = load_effective_authorized_posture()?;
    if let Some(err) = managed_policy_blocks_unlock_request(&effective, scope, None) {
        return Err(err);
    }
    let global = project_dir_is_global_install(project_dir);
    let covered = if global {
        find_active_global_unlock(scope, None, &[])?.is_some()
    } else {
        find_active_project_unlock(scope, project_dir, None, &[])?.is_some()
    };
    if covered {
        return Ok(None);
    }
    let target = if global {
        UnlockTargetKind::Global
    } else {
        UnlockTargetKind::Project
    };
    Ok(Some(lpm_common::SecurityApprovalRequiredErrorContext {
        message: format!("{} requires explicit approval", scope.as_str()),
        requested_scopes: vec![scope.as_str().to_string()],
        project_root: (!global).then(|| canonical_project_root(project_dir)),
        suggested_command: Some(suggested_unlock_command(scope.as_str(), target, &[])),
    }))
}

fn prompt_for_global_unlock(
    scope: ApprovalScope,
    ttl_secs: u64,
    min_release_age_secs: Option<u64>,
    packages: &[String],
    message: &str,
) -> Result<(), LpmError> {
    let messages = build_unlock_prompt_messages_with_min_age(
        scope.as_str(),
        UnlockTargetKind::Global,
        None,
        packages,
        Some(ttl_secs),
        scope == ApprovalScope::CooldownBypass,
        min_release_age_secs,
    );
    lpm_cli_ui::output::warn(message);
    lpm_cli_ui::output::warn(&messages.terminal_warning);
    let confirmed = request_native_approval(&messages.native_prompt)?;

    if !confirmed {
        record_audit_event(
            AuditRecord::new("guarded-attempt", false, vec![scope.as_str().to_string()])
                .packages(packages.to_vec())
                .source(ApprovalSource::CliFlag)
                .detail(format!("user declined {}", scope.as_str())),
        );
        return Err(approval_required_error(
            format!("{} requires explicit approval", scope.as_str()),
            vec![scope.as_str().to_string()],
            None,
            suggested_unlock_command_for_request(&UnlockRetryRequest {
                selector: scope.as_str(),
                target: UnlockTargetKind::Global,
                project_dir: None,
                ttl_secs,
                min_release_age_secs: min_release_age_secs.filter(|&secs| secs > 0),
                packages,
            }),
        ));
    }

    let grant =
        create_global_unlock_grant_for_scopes(&[scope], ttl_secs, min_release_age_secs, packages);
    persist_unlock_grant(&grant)?;
    record_audit_event(
        AuditRecord::new("unlock-granted", true, vec![scope.as_str().to_string()])
            .packages(packages.to_vec())
            .source(ApprovalSource::CliFlag)
            .unlock_id(grant.id)
            .detail(format!(
                "temporary global unlock granted for {}",
                scope.as_str()
            )),
    );
    lpm_cli_ui::output::success(&format!(
        "Approved {} globally for {}.",
        scope.as_str(),
        format_unlock_duration(ttl_secs),
    ));
    Ok(())
}

pub fn ensure_global_unlock(
    scope: ApprovalScope,
    json_output: bool,
    source: ApprovalSource,
    message: &str,
    packages: &[String],
) -> Result<(), LpmError> {
    ensure_global_unlock_with_min_age(scope, json_output, source, message, None, packages)
}

pub(super) fn ensure_global_unlock_with_min_age(
    scope: ApprovalScope,
    json_output: bool,
    source: ApprovalSource,
    message: &str,
    min_release_age_secs: Option<u64>,
    packages: &[String],
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    if let Some(err) = managed_policy_blocks_unlock_request(&effective, scope, min_release_age_secs)
    {
        record_audit_event(
            AuditRecord::new("guarded-attempt", false, vec![scope.as_str().to_string()])
                .packages(packages.to_vec())
                .source(source)
                .detail(message),
        );
        return Err(err);
    }
    if let Some(grant) = find_active_global_unlock(scope, min_release_age_secs, packages)? {
        record_audit_event(
            AuditRecord::new("guarded-attempt", true, vec![scope.as_str().to_string()])
                .packages(packages.to_vec())
                .source(source)
                .unlock_id(grant.id)
                .detail(message),
        );
        return Ok(());
    }

    if matches!(source, ApprovalSource::CliFlag | ApprovalSource::EnvVar)
        && !is_automation(json_output)
    {
        return prompt_for_global_unlock(
            scope,
            DEFAULT_UNLOCK_TTL_SECS,
            min_release_age_secs,
            packages,
            message,
        );
    }

    record_audit_event(
        AuditRecord::new("guarded-attempt", false, vec![scope.as_str().to_string()])
            .packages(packages.to_vec())
            .source(source)
            .detail(message),
    );
    let suggested_min_age = if scope == ApprovalScope::CooldownBypass
        && effective
            .managed_floors
            .minimum_release_age_secs
            .is_some_and(|managed| managed > 0)
    {
        min_release_age_secs.filter(|&secs| secs > 0)
    } else {
        None
    };
    Err(approval_required_error(
        format!("{} requires explicit approval", scope.as_str()),
        vec![scope.as_str().to_string()],
        None,
        Some(suggested_unlock_command_with_min_age(
            scope.as_str(),
            UnlockTargetKind::Global,
            suggested_min_age,
            packages,
        )),
    ))
}

pub fn unlock_scopes_command(
    selector: &str,
    scopes: &[ApprovalScope],
    project_dir: &Path,
    ttl: UnlockTtl,
    json_output: bool,
    min_release_age_secs: Option<u64>,
    packages: &[String],
) -> Result<UnlockGrant, LpmError> {
    let ttl_secs = ttl.as_secs();
    let requested_scopes = normalized_scopes(scopes);
    if requested_scopes.is_empty() {
        return Err(LpmError::Internal(
            "at least one unlock scope is required".into(),
        ));
    }
    let effective = load_effective_authorized_posture()?;
    for scope in &requested_scopes {
        if let Some(err) =
            managed_policy_blocks_unlock_request(&effective, *scope, min_release_age_secs)
        {
            return Err(err);
        }
    }
    let retry_request = UnlockRetryRequest {
        selector,
        target: UnlockTargetKind::Project,
        project_dir: Some(project_dir),
        ttl_secs,
        min_release_age_secs: min_release_age_secs.filter(|&secs| secs > 0),
        packages,
    };
    if is_automation(json_output) {
        return Err(approval_required_error(
            format!("{selector} requires an interactive approval terminal"),
            scope_names(&requested_scopes),
            Some(canonical_project_root(project_dir)),
            suggested_unlock_command_for_request(&retry_request),
        ));
    }

    let messages = build_unlock_prompt_messages_with_min_age(
        selector,
        UnlockTargetKind::Project,
        Some(project_dir),
        packages,
        Some(ttl_secs),
        requested_scopes.contains(&ApprovalScope::CooldownBypass),
        min_release_age_secs,
    );
    lpm_cli_ui::output::warn(&messages.terminal_warning);
    let confirmed = request_native_approval(&messages.native_prompt)?;
    if !confirmed {
        record_audit_event(
            AuditRecord::new("unlock-granted", false, scope_names(&requested_scopes))
                .project_root(canonical_project_root(project_dir))
                .packages(packages.to_vec())
                .source(ApprovalSource::SecurityCommand)
                .detail(format!("user declined {selector}")),
        );
        return Err(approval_required_error(
            format!("{selector} requires explicit approval"),
            scope_names(&requested_scopes),
            Some(canonical_project_root(project_dir)),
            suggested_unlock_command_for_request(&retry_request),
        ));
    }
    let grant = create_unlock_grant_for_scopes(
        &requested_scopes,
        project_dir,
        ttl_secs,
        min_release_age_secs,
        packages,
    );
    persist_unlock_grant(&grant)?;
    record_audit_event(
        AuditRecord::new("unlock-granted", true, scope_names(&requested_scopes))
            .project_root(canonical_project_root(project_dir))
            .packages(packages.to_vec())
            .source(ApprovalSource::SecurityCommand)
            .unlock_id(grant.id.clone())
            .detail(format!("temporary unlock granted for {selector}")),
    );
    Ok(grant)
}

pub fn unlock_global_scopes_command(
    selector: &str,
    scopes: &[ApprovalScope],
    ttl: UnlockTtl,
    json_output: bool,
    min_release_age_secs: Option<u64>,
    packages: &[String],
) -> Result<UnlockGrant, LpmError> {
    let ttl_secs = ttl.as_secs();
    let requested_scopes = normalized_scopes(scopes);
    if requested_scopes.is_empty() {
        return Err(LpmError::Internal(
            "at least one unlock scope is required".into(),
        ));
    }
    let effective = load_effective_authorized_posture()?;
    for scope in &requested_scopes {
        if let Some(err) =
            managed_policy_blocks_unlock_request(&effective, *scope, min_release_age_secs)
        {
            return Err(err);
        }
    }
    let retry_request = UnlockRetryRequest {
        selector,
        target: UnlockTargetKind::Global,
        project_dir: None,
        ttl_secs,
        min_release_age_secs: min_release_age_secs.filter(|&secs| secs > 0),
        packages,
    };
    if is_automation(json_output) {
        return Err(approval_required_error(
            format!("{selector} requires an interactive approval terminal"),
            scope_names(&requested_scopes),
            None,
            suggested_unlock_command_for_request(&retry_request),
        ));
    }

    let messages = build_unlock_prompt_messages_with_min_age(
        selector,
        UnlockTargetKind::Global,
        None,
        packages,
        Some(ttl_secs),
        requested_scopes.contains(&ApprovalScope::CooldownBypass),
        min_release_age_secs,
    );
    lpm_cli_ui::output::warn(&messages.terminal_warning);
    let confirmed = request_native_approval(&messages.native_prompt)?;
    if !confirmed {
        record_audit_event(
            AuditRecord::new("unlock-granted", false, scope_names(&requested_scopes))
                .packages(packages.to_vec())
                .source(ApprovalSource::SecurityCommand)
                .detail(format!("user declined {selector}")),
        );
        return Err(approval_required_error(
            format!("{selector} requires explicit approval"),
            scope_names(&requested_scopes),
            None,
            suggested_unlock_command_for_request(&retry_request),
        ));
    }
    let grant = create_global_unlock_grant_for_scopes(
        &requested_scopes,
        ttl_secs,
        min_release_age_secs,
        packages,
    );
    persist_unlock_grant(&grant)?;
    record_audit_event(
        AuditRecord::new("unlock-granted", true, scope_names(&requested_scopes))
            .packages(packages.to_vec())
            .source(ApprovalSource::SecurityCommand)
            .unlock_id(grant.id.clone())
            .detail(format!("temporary global unlock granted for {selector}")),
    );
    Ok(grant)
}
