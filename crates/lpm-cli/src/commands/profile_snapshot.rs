//! Hidden `lpm internal-profile-snapshot` helper spawned off-thread by the
//! macOS menubar's Profile tab.

use crate::auth;
use crate::commands::{cache_prune, remote_cache, whoami};
use lpm_common::{LpmError, LpmRoot};
use lpm_registry::{RegistryClient, client::AuthPosture};
use lpm_sessions::profile::{
    ConnectionSeverity, ConnectionVerifyResult, LocalStoreSummary, PROFILE_SCHEMA_VERSION,
    ProfileConnection, ProfileScope, ProfileSnapshot, ProfileUsage, now_utc_secs,
    write_cached_profile,
};
#[cfg(unix)]
use std::collections::HashSet;
use std::path::Path;

const MAX_STORE_WALK_ENTRIES: usize = 500_000;

pub async fn run(
    client: &RegistryClient,
    verify: Option<&str>,
    skip_store: bool,
) -> Result<(), LpmError> {
    if let Some(target_id) = verify {
        let result = verify_connection(client, target_id).await;
        println!(
            "{}",
            serde_json::to_string(&result).map_err(|e| LpmError::Sessions(e.to_string()))?
        );
        return Ok(());
    }

    let root = LpmRoot::from_env()?;
    let snapshot = collect_profile_snapshot(client, &root, skip_store).await;
    let _ = write_cached_profile(&root, &snapshot);
    println!(
        "{}",
        serde_json::to_string(&snapshot).map_err(|e| LpmError::Sessions(e.to_string()))?
    );
    Ok(())
}

async fn verify_connection(client: &RegistryClient, target_id: &str) -> ConnectionVerifyResult {
    let target = target_id.trim();
    if target.eq_ignore_ascii_case("lpm.dev") {
        let has_auth = client
            .has_bearer_for_posture(AuthPosture::AuthRequired)
            .unwrap_or(false);
        if !has_auth {
            return ConnectionVerifyResult {
                id: "lpm.dev".to_string(),
                status: "Not logged in — run `lpm login`".to_string(),
                severity: ConnectionSeverity::Error,
            };
        }
        return match client.whoami().await {
            Ok(user) => {
                let handle = user
                    .profile_username
                    .as_deref()
                    .or(user.username.as_deref())
                    .unwrap_or("authenticated");
                ConnectionVerifyResult {
                    id: "lpm.dev".to_string(),
                    status: format!(
                        "Verified as {}",
                        lpm_common::sanitize_server_text(handle, 48)
                    ),
                    severity: ConnectionSeverity::Ok,
                }
            }
            Err(error) => {
                let text = error.to_string();
                let lower = text.to_ascii_lowercase();
                let (status, severity) = if lower.contains("401")
                    || lower.contains("unauthorized")
                    || lower.contains("expired")
                    || lower.contains("not logged in")
                {
                    (
                        "Session expired — run `lpm login`".to_string(),
                        ConnectionSeverity::Error,
                    )
                } else {
                    (
                        lpm_common::sanitize_server_text(&text, 120),
                        ConnectionSeverity::Warning,
                    )
                };
                ConnectionVerifyResult {
                    id: "lpm.dev".to_string(),
                    status,
                    severity,
                }
            }
        };
    }

    for reg in auth::list_registry_auth_statuses() {
        if reg.name.eq_ignore_ascii_case(target) {
            let (status, severity) = classify_status_text(&reg.status, reg.storage.degraded);
            return ConnectionVerifyResult {
                id: reg.name,
                status,
                severity,
            };
        }
    }

    for integration in whoami::integrations() {
        if integration.name.eq_ignore_ascii_case(target) {
            let (status, severity) =
                classify_status_text(&integration.status, integration.storage.degraded);
            return ConnectionVerifyResult {
                id: integration.name.to_string(),
                status,
                severity,
            };
        }
    }

    ConnectionVerifyResult {
        id: lpm_common::sanitize_server_text(target, 80),
        status: "Not configured".to_string(),
        severity: ConnectionSeverity::Warning,
    }
}

async fn collect_profile_snapshot(
    client: &RegistryClient,
    root: &LpmRoot,
    skip_store: bool,
) -> ProfileSnapshot {
    let observed_at_utc = now_utc_secs();
    let root_for_store = root.clone();
    let store_task = tokio::task::spawn_blocking(move || {
        if skip_store {
            LocalStoreSummary::default()
        } else {
            collect_local_store_summary(&root_for_store)
        }
    });

    let storage_status = whoami::active_auth_storage_status(client)
        .unwrap_or_else(|_| auth::AuthStorageStatus::none());
    let secure_storage = match storage_status.human_label() {
        Some(label) if label.to_ascii_lowercase().contains("keychain") => "Keychain".to_string(),
        Some(label) => lpm_common::sanitize_server_text(label, 40),
        None => "None".to_string(),
    };

    let has_bearer = client
        .has_bearer_for_posture(AuthPosture::AuthRequired)
        .unwrap_or(false);

    let mut logged_in = false;
    let mut username = None;
    let mut email_masked = None;
    let mut plan = None;
    let mut pool_access = None;
    let mut mfa_enabled = None;
    let mut usage = ProfileUsage::default();
    let mut scopes = Vec::new();
    let mut error = None;
    let mut lpm_connection = ProfileConnection {
        id: "lpm.dev".to_string(),
        name: "lpm.dev".to_string(),
        status: "Not logged in".to_string(),
        severity: ConnectionSeverity::Warning,
        verifiable: true,
    };

    if has_bearer {
        let session = client.session().cloned();
        let (whoami_res, remote_cache_res) = tokio::join!(
            client.whoami(),
            remote_cache::fetch_lpm_account_status(session),
        );

        match whoami_res {
            Ok(user) => {
                logged_in = true;
                let display_name = user
                    .profile_username
                    .as_deref()
                    .or(user.username.as_deref())
                    .map(|s| lpm_common::sanitize_server_text(s, 64));
                let raw_email = user
                    .email
                    .as_deref()
                    .or(user.username.as_deref().filter(|u| u.contains('@')));
                username = display_name;
                email_masked = raw_email.map(|e| {
                    lpm_common::sanitize_server_text(&whoami::mask_email_for_display(e), 80)
                });
                plan = user.plan_tier.as_deref().map(|tier| {
                    lpm_common::sanitize_server_text(&whoami::format_plan_tier(tier), 32)
                });
                pool_access = user.has_pool_access;
                mfa_enabled = user.mfa_enabled;

                if let Some(u) = &user.usage {
                    let counted = u
                        .counted_storage_bytes
                        .unwrap_or(u.storage_bytes)
                        .min(u.storage_bytes);
                    usage.storage_used_bytes = Some(counted);
                    usage.private_packages = Some(u.private_packages);
                }
                if let Some(l) = &user.limits {
                    usage.storage_limit_bytes = l.storage_bytes;
                    usage.private_packages_limit = l
                        .private_packages
                        .filter(|&limit| limit > 0 && limit != u32::MAX);
                }

                if let Some(profile) = &user.profile_username {
                    scopes.push(ProfileScope {
                        label: "Personal".to_string(),
                        pattern: format!(
                            "@lpm.dev/{}.*",
                            lpm_common::sanitize_server_text(profile, 48)
                        ),
                    });
                }
                for org in &user.organizations {
                    let org_name = org.name.as_deref().unwrap_or(&org.slug);
                    let label = org.role.as_deref().filter(|r| !r.is_empty()).map_or_else(
                        || lpm_common::sanitize_server_text(org_name, 32),
                        |role| {
                            format!(
                                "{} ({})",
                                lpm_common::sanitize_server_text(org_name, 24),
                                lpm_common::sanitize_server_text(role, 16)
                            )
                        },
                    );
                    scopes.push(ProfileScope {
                        label,
                        pattern: format!(
                            "@lpm.dev/{}.*",
                            lpm_common::sanitize_server_text(&org.slug, 48)
                        ),
                    });
                }

                lpm_connection = ProfileConnection {
                    id: "lpm.dev".to_string(),
                    name: "lpm.dev".to_string(),
                    status: if storage_status.degraded {
                        "Authenticated (file fallback)".to_string()
                    } else {
                        "Authenticated".to_string()
                    },
                    severity: if storage_status.degraded {
                        ConnectionSeverity::Warning
                    } else {
                        ConnectionSeverity::Ok
                    },
                    verifiable: true,
                };
            }
            Err(err) => {
                let text = lpm_common::sanitize_server_text(&err.to_string(), 180);
                let lower = text.to_ascii_lowercase();
                let auth_failed = lower.contains("401")
                    || lower.contains("unauthorized")
                    || lower.contains("expired");
                lpm_connection = ProfileConnection {
                    id: "lpm.dev".to_string(),
                    name: "lpm.dev".to_string(),
                    status: if auth_failed {
                        "Session expired — run `lpm login`".to_string()
                    } else {
                        "Could not verify right now".to_string()
                    },
                    severity: if auth_failed {
                        ConnectionSeverity::Error
                    } else {
                        ConnectionSeverity::Warning
                    },
                    verifiable: true,
                };
                error = Some(text);
            }
        }

        if let Ok((used, limit, status)) = remote_cache_res {
            usage.remote_cache_used_bytes = used;
            usage.remote_cache_limit_bytes = limit;
            usage.remote_cache_status = status.map(|s| lpm_common::sanitize_server_text(&s, 32));
        }
    }

    let expiry_warnings = auth::check_token_expiry_warnings();
    let mut connections = vec![lpm_connection];
    for reg in auth::list_registry_auth_statuses() {
        let mut status = reg.status;
        let mut degraded = reg.storage.degraded;
        if let Some(warning) = expiry_warnings.iter().find(|w| {
            w.to_ascii_lowercase()
                .contains(&reg.name.to_ascii_lowercase())
        }) {
            status = warning.clone();
            degraded = true;
        }
        let (clean_status, severity) = classify_status_text(&status, degraded);
        connections.push(ProfileConnection {
            id: reg.name.clone(),
            name: lpm_common::sanitize_server_text(&reg.name, 48),
            status: clean_status,
            severity,
            verifiable: true,
        });
    }
    for integration in whoami::integrations() {
        let (clean_status, severity) =
            classify_status_text(&integration.status, integration.storage.degraded);
        connections.push(ProfileConnection {
            id: integration.name.to_string(),
            name: integration.name.to_string(),
            status: clean_status,
            severity,
            verifiable: true,
        });
    }

    let local_store = store_task.await.unwrap_or_default();

    ProfileSnapshot {
        schema_version: PROFILE_SCHEMA_VERSION,
        observed_at_utc,
        logged_in,
        username,
        email_masked,
        plan,
        pool_access,
        mfa_enabled,
        secure_storage,
        storage_degraded: storage_status.degraded,
        usage,
        local_store,
        scopes,
        connections,
        error,
    }
}

fn classify_status_text(raw: &str, degraded: bool) -> (String, ConnectionSeverity) {
    let clean = lpm_common::sanitize_server_text(raw, 100);
    let lower = clean.to_ascii_lowercase();
    let severity = if lower.contains("expired")
        || lower.contains("invalid")
        || lower.contains("failed")
        || lower.contains("error")
        || lower.contains("revoked")
    {
        ConnectionSeverity::Error
    } else if degraded
        || lower.contains("expires")
        || lower.contains("re-login")
        || lower.contains("warning")
        || lower.contains("fallback")
    {
        ConnectionSeverity::Warning
    } else {
        ConnectionSeverity::Ok
    };
    let display = if let Some(first) = clean.chars().next() {
        format!("{}{}", first.to_uppercase(), &clean[first.len_utf8()..])
    } else {
        "Configured".to_string()
    };
    (display, severity)
}

fn collect_local_store_summary(root: &LpmRoot) -> LocalStoreSummary {
    let total_bytes = measure_deduped_store_bytes(&root.store_root());
    match cache_prune::preview_for_profile(root) {
        Ok(summary) => {
            if summary.registry_corrupt {
                LocalStoreSummary {
                    total_bytes,
                    unused_bytes: None,
                    unused_packages: None,
                    registry_warning: Some(
                        "Project registry needs attention; run `lpm cache prune` for details."
                            .to_string(),
                    ),
                }
            } else if summary.registry_missing {
                LocalStoreSummary {
                    total_bytes,
                    unused_bytes: Some(summary.tombstone_bytes_freed),
                    unused_packages: Some(summary.tombstones_pending),
                    registry_warning: None,
                }
            } else {
                let unused_packages = summary
                    .link_entries_orphaned
                    .len()
                    .saturating_add(summary.object_entries_orphaned.len())
                    .saturating_add(summary.tombstones_pending);
                LocalStoreSummary {
                    total_bytes,
                    unused_bytes: Some(summary.bytes_freed_or_eligible),
                    unused_packages: Some(unused_packages),
                    registry_warning: None,
                }
            }
        }
        Err(_) => LocalStoreSummary {
            total_bytes,
            unused_bytes: None,
            unused_packages: None,
            registry_warning: None,
        },
    }
}

/// Computes the physical disk usage of `store_dir` without following symlinks,
/// deduplicating hardlinked files by `(dev, ino)` on Unix.
pub(crate) fn measure_deduped_store_bytes(store_dir: &Path) -> u64 {
    let mut total: u64 = 0;
    let mut visited_entries: usize = 0;
    #[cfg(unix)]
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut stack = vec![store_dir.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited_entries += 1;
            if visited_entries > MAX_STORE_WALK_ENTRIES {
                return total;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    if !seen_inodes.insert((meta.dev(), meta.ino())) {
                        continue;
                    }
                }
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measure_deduped_store_bytes_deduplicates_hardlinks_and_skips_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let v3 = dir.path().join("v3");
        std::fs::create_dir_all(&v3).unwrap();
        let original = v3.join("blob.bin");
        std::fs::write(&original, vec![42u8; 4096]).unwrap();

        #[cfg(unix)]
        {
            std::fs::hard_link(&original, v3.join("blob-hardlink.bin")).unwrap();
            let outside = dir.path().join("outside.bin");
            std::fs::write(&outside, vec![7u8; 8192]).unwrap();
            std::os::unix::fs::symlink(&outside, v3.join("symlink.bin")).unwrap();
        }

        assert_eq!(measure_deduped_store_bytes(&v3), 4096);
    }

    #[test]
    fn classify_status_text_distinguishes_ok_warning_and_error() {
        assert_eq!(
            classify_status_text("authenticated", false),
            ("Authenticated".to_string(), ConnectionSeverity::Ok)
        );
        assert_eq!(
            classify_status_text("token expires in 3 days", false).1,
            ConnectionSeverity::Warning
        );
        assert_eq!(
            classify_status_text("authenticated", true).1,
            ConnectionSeverity::Warning
        );
        assert_eq!(
            classify_status_text("token expired", false).1,
            ConnectionSeverity::Error
        );
    }
}
