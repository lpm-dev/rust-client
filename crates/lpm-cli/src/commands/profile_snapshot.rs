//! Hidden `lpm internal-profile-snapshot` helper spawned off-thread by the
//! macOS menubar's Profile tab.

use crate::auth;
use crate::commands::{cache_prune, remote_cache, whoami};
use lpm_common::{LpmError, LpmRoot};
use lpm_registry::{RegistryClient, client::AuthPosture};
use lpm_sessions::profile::{
    ConnectionSeverity, ConnectionVerifyResult, LocalStoreSummary, PROFILE_SCHEMA_VERSION,
    ProfileConnection, ProfileScope, ProfileSnapshot, ProfileUsage, StorePruneResult,
    clear_cached_profile, format_decimal_bytes, now_utc_secs, read_cached_profile,
    write_cached_profile,
};
#[cfg(unix)]
use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};

const REMOTE_CACHE_STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const STORE_SUMMARY_TIMEOUT: Duration = Duration::from_secs(6);
const STORE_WALK_BUDGET: Duration = Duration::from_secs(4);
const MAX_STORE_WALK_ENTRIES: usize = 2_000_000;

pub async fn run(
    client: &RegistryClient,
    verify: Option<&str>,
    skip_store: bool,
    prune_store: bool,
) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()?;

    if prune_store {
        let root_clone = root.clone();
        let summary = tokio::task::spawn_blocking(move || {
            cache_prune::apply_for_doctor(&root_clone, clear_cached_profile)
        })
        .await
        .map_err(|e| LpmError::Sessions(format!("store prune worker panicked: {e}")))??;
        clear_cached_profile(&root);
        let bytes_freed = summary
            .observed_physical_bytes_freed
            .unwrap_or(summary.bytes_freed_or_eligible);
        let removed_count = summary
            .link_entries_orphaned
            .len()
            .saturating_add(summary.object_entries_orphaned.len())
            .saturating_add(summary.cas_tree_files_orphaned.len())
            .saturating_add(summary.cas_blob_files_orphaned.len())
            .saturating_add(summary.cas_source_record_files_orphaned.len())
            .saturating_add(summary.cas_source_validation_files_orphaned.len())
            .saturating_add(summary.cas_materialized_entries_orphaned.len())
            .saturating_add(summary.compat_islands_orphaned.len())
            .saturating_add(summary.build_artifacts_orphaned.len())
            .saturating_add(summary.tombstones_swept);
        let message = if bytes_freed > 0 {
            format!(
                "Cleaned local store ({} freed).",
                format_decimal_bytes(bytes_freed)
            )
        } else if removed_count > 0 {
            format!(
                "Cleaned local store ({removed_count} unused {} removed).",
                if removed_count == 1 { "item" } else { "items" }
            )
        } else {
            "Local store is already clean.".to_string()
        };
        let result = StorePruneResult {
            bytes_freed,
            message,
        };
        println!(
            "{}",
            serde_json::to_string(&result).map_err(|e| LpmError::Sessions(e.to_string()))?
        );
        return Ok(());
    }

    if let Some(target_id) = verify {
        let result = verify_connection(client, target_id).await;
        println!(
            "{}",
            serde_json::to_string(&result).map_err(|e| LpmError::Sessions(e.to_string()))?
        );
        return Ok(());
    }

    // Retry once if an external login or logout rotated the account generation
    // mid-fetch so the Profile tab self-heals immediately without showing stale data.
    let (gen_before, snapshot, cacheable) = {
        let first_gen = lpm_sessions::cache_check::generation(&root);
        let (first_snap, first_cacheable) = collect_profile_snapshot(
            client,
            &root,
            first_gen.as_deref().unwrap_or(""),
            skip_store,
        )
        .await;
        let after_first = lpm_sessions::cache_check::generation(&root);
        if first_gen == after_first {
            (first_gen, first_snap, first_cacheable)
        } else {
            let second_gen = after_first;
            let (second_snap, second_cacheable) = collect_profile_snapshot(
                client,
                &root,
                second_gen.as_deref().unwrap_or(""),
                skip_store,
            )
            .await;
            let after_second = lpm_sessions::cache_check::generation(&root);
            if second_gen != after_second {
                return Err(LpmError::Sessions(
                    "Account state changed while refreshing profile; refresh again.".into(),
                ));
            }
            (second_gen, second_snap, second_cacheable)
        }
    };
    if cacheable
        && !skip_store
        && let Some(ref current_gen) = gen_before
        && !current_gen.is_empty()
    {
        let _ = write_cached_profile(&root, &snapshot);
    }
    println!(
        "{}",
        serde_json::to_string(&snapshot).map_err(|e| LpmError::Sessions(e.to_string()))?
    );
    Ok(())
}

fn safe_display_handle(profile_username: Option<&str>, username: Option<&str>) -> Option<String> {
    if let Some(profile) = profile_username.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(lpm_common::sanitize_server_text(profile, 64));
    }
    let fallback = username.map(str::trim).filter(|s| !s.is_empty())?;
    if fallback.contains('@') {
        Some(lpm_common::sanitize_server_text(
            &whoami::mask_email_for_display(fallback),
            64,
        ))
    } else {
        Some(lpm_common::sanitize_server_text(fallback, 64))
    }
}

async fn verify_connection(client: &RegistryClient, target_id: &str) -> ConnectionVerifyResult {
    let target = target_id.trim();
    if target.eq_ignore_ascii_case("lpm.dev") {
        let has_auth = match client.has_bearer_for_posture(AuthPosture::AuthRequired) {
            Ok(present) => present,
            Err(error) => {
                return ConnectionVerifyResult {
                    id: "lpm.dev".to_string(),
                    status: lpm_common::sanitize_server_text(&error.to_string(), 120),
                    severity: ConnectionSeverity::Warning,
                };
            }
        };
        if !has_auth {
            return ConnectionVerifyResult {
                id: "lpm.dev".to_string(),
                status: "Not logged in — run `lpm login`".to_string(),
                severity: ConnectionSeverity::Error,
            };
        }
        return match client.whoami().await {
            Ok(user) => {
                let handle =
                    safe_display_handle(user.profile_username.as_deref(), user.username.as_deref())
                        .unwrap_or_else(|| "authenticated".to_string());
                ConnectionVerifyResult {
                    id: "lpm.dev".to_string(),
                    status: format!("Verified as {handle}"),
                    severity: ConnectionSeverity::Ok,
                }
            }
            Err(error) => {
                let text = error.to_string();
                let (status, severity) = if is_auth_rejection(&error) {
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

    ConnectionVerifyResult {
        id: lpm_common::sanitize_server_text(target, 80),
        status: "Live verification is only supported for lpm.dev.".to_string(),
        severity: ConnectionSeverity::Warning,
    }
}

fn is_auth_rejection(error: &LpmError) -> bool {
    error.is_credential_failure() || matches!(error, LpmError::Http { status: 401, .. })
}

async fn collect_profile_snapshot(
    client: &RegistryClient,
    root: &LpmRoot,
    account_generation: &str,
    skip_store: bool,
) -> (ProfileSnapshot, bool) {
    let observed_at_utc = now_utc_secs();
    let cached_prior = read_cached_profile(root);
    // Run store inspection on a detached OS thread rather than Tokio's blocking
    // pool so `Runtime::drop` never stalls helper exit past `STORE_SUMMARY_TIMEOUT`.
    let (store_tx, store_rx) = tokio::sync::oneshot::channel();
    if skip_store {
        let _ = store_tx.send((LocalStoreSummary::default(), true));
    } else {
        let root_for_store = root.clone();
        let _ = std::thread::Builder::new()
            .name("lpm-profile-store".to_string())
            .spawn(move || {
                let summary = collect_local_store_summary(&root_for_store);
                let _ = store_tx.send(summary);
            });
    }

    let storage_status = whoami::active_auth_storage_status(client)
        .unwrap_or_else(|_| auth::AuthStorageStatus::none());
    let secure_storage = match storage_status.human_label() {
        Some(label) if label.to_ascii_lowercase().contains("keychain") => "Keychain".to_string(),
        Some(label) => lpm_common::sanitize_server_text(label, 40),
        None => "None".to_string(),
    };

    let bearer_check = client.has_bearer_for_posture(AuthPosture::AuthRequired);

    let mut logged_in = false;
    let mut username = None;
    let mut email_masked = None;
    let mut plan = None;
    let mut pool_access = None;
    let mut mfa_enabled = None;
    let mut usage = ProfileUsage::default();
    let mut scopes = Vec::new();
    let mut error = None;
    let mut cacheable = true;
    let mut lpm_connection = ProfileConnection {
        id: "lpm.dev".to_string(),
        name: "lpm.dev".to_string(),
        status: "Not logged in".to_string(),
        severity: ConnectionSeverity::Warning,
        verifiable: true,
    };

    match bearer_check {
        Ok(true) => {
            let session = client.session().cloned();
            let (whoami_res, remote_cache_res) = tokio::join!(
                client.whoami(),
                tokio::time::timeout(
                    REMOTE_CACHE_STATUS_TIMEOUT,
                    remote_cache::fetch_lpm_account_status(session),
                ),
            );

            match whoami_res {
                Ok(user) => {
                    logged_in = true;
                    username = safe_display_handle(
                        user.profile_username.as_deref(),
                        user.username.as_deref(),
                    );
                    let raw_email = user
                        .email
                        .as_deref()
                        .or(user.username.as_deref().filter(|u| u.contains('@')));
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
                    let auth_failed = is_auth_rejection(&err);
                    if auth_failed {
                        lpm_connection = ProfileConnection {
                            id: "lpm.dev".to_string(),
                            name: "lpm.dev".to_string(),
                            status: "Session expired — run `lpm login`".to_string(),
                            severity: ConnectionSeverity::Error,
                            verifiable: true,
                        };
                        error = Some(text);
                    } else {
                        // Transient network/server error: never overwrite the disk
                        // cache with a signed-out state; preserve the last verified
                        // identity when available.
                        cacheable = false;
                        if let Some(prev) = cached_prior.as_ref().filter(|p| p.logged_in) {
                            logged_in = true;
                            username = prev.username.clone();
                            email_masked = prev.email_masked.clone();
                            plan = prev.plan.clone();
                            pool_access = prev.pool_access;
                            mfa_enabled = prev.mfa_enabled;
                            usage = prev.usage.clone();
                            scopes = prev.scopes.clone();
                        } else {
                            logged_in = true;
                        }
                        lpm_connection = ProfileConnection {
                            id: "lpm.dev".to_string(),
                            name: "lpm.dev".to_string(),
                            status: "Could not reach lpm.dev right now".to_string(),
                            severity: ConnectionSeverity::Warning,
                            verifiable: true,
                        };
                        error = Some(format!(
                            "Offline or registry unreachable; showing last verified profile. ({text})"
                        ));
                    }
                }
            }

            match remote_cache_res {
                Ok(Ok((used, limit, status))) => {
                    usage.remote_cache_used_bytes = used;
                    usage.remote_cache_limit_bytes = limit;
                    usage.remote_cache_status =
                        status.map(|s| lpm_common::sanitize_server_text(&s, 32));
                }
                Ok(Err(_)) | Err(_) => {
                    // Timeout or fetch error: avoid caching incomplete remote-cache usage.
                    cacheable = false;
                }
            }
        }
        Ok(false) => {}
        Err(err) => {
            cacheable = false;
            let text = lpm_common::sanitize_server_text(&err.to_string(), 180);
            if let Some(prev) = cached_prior.as_ref().filter(|p| p.logged_in) {
                logged_in = true;
                username = prev.username.clone();
                email_masked = prev.email_masked.clone();
                plan = prev.plan.clone();
                pool_access = prev.pool_access;
                mfa_enabled = prev.mfa_enabled;
                usage = prev.usage.clone();
                scopes = prev.scopes.clone();
            }
            lpm_connection = ProfileConnection {
                id: "lpm.dev".to_string(),
                name: "lpm.dev".to_string(),
                status: "Could not read credentials right now".to_string(),
                severity: ConnectionSeverity::Warning,
                verifiable: true,
            };
            error = Some(text);
        }
    }

    let expiry_warnings = auth::check_token_expiry_warnings();
    let mut connections = vec![lpm_connection];
    for reg in auth::list_registry_auth_statuses() {
        let mut status = reg.status;
        let mut degraded = reg.storage.degraded;
        let prefix = format!("{} ", reg.name.to_ascii_lowercase());
        if let Some(warning) = expiry_warnings
            .iter()
            .find(|w| w.to_ascii_lowercase().starts_with(&prefix))
        {
            status = warning.clone();
            degraded = true;
        }
        let (clean_status, severity) = classify_status_text(&status, degraded);
        connections.push(ProfileConnection {
            id: reg.name.clone(),
            name: lpm_common::sanitize_server_text(&reg.name, 48),
            status: clean_status,
            severity,
            verifiable: false,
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
            verifiable: false,
        });
    }

    let local_store = match tokio::time::timeout(STORE_SUMMARY_TIMEOUT, store_rx).await {
        Ok(Ok((summary, store_cacheable))) => {
            if !store_cacheable {
                cacheable = false;
            }
            summary
        }
        Ok(Err(_)) => {
            cacheable = false;
            let mut fallback = cached_prior.map(|p| p.local_store).unwrap_or_default();
            fallback.registry_warning =
                Some("Could not inspect local store right now; refresh to retry.".to_string());
            fallback
        }
        Err(_) => {
            cacheable = false;
            let mut fallback = cached_prior.map(|p| p.local_store).unwrap_or_default();
            fallback.registry_warning = Some(
                "Store inspection timed out; refresh in a moment to update sizes.".to_string(),
            );
            fallback
        }
    };

    (
        ProfileSnapshot {
            schema_version: PROFILE_SCHEMA_VERSION,
            account_generation: account_generation.to_string(),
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
        },
        cacheable,
    )
}

fn classify_status_text(raw: &str, degraded: bool) -> (String, ConnectionSeverity) {
    let clean = lpm_common::sanitize_server_text(raw, 100);
    let lower = clean.to_ascii_lowercase();
    let is_uncertain_expiry = lower.contains("may be expired");
    let severity = if !is_uncertain_expiry
        && (lower.contains("expired")
            || lower.contains("invalid")
            || lower.contains("failed")
            || lower.contains("error")
            || lower.contains("revoked"))
    {
        ConnectionSeverity::Error
    } else if degraded
        || is_uncertain_expiry
        || lower.contains("expires")
        || lower.contains("re-login")
        || lower.contains("warning")
        || lower.contains("fallback")
    {
        ConnectionSeverity::Warning
    } else {
        ConnectionSeverity::Ok
    };
    let display = if clean.is_empty() {
        "Configured".to_string()
    } else if clean
        .split_whitespace()
        .next()
        .is_some_and(|first| first.contains('.') || first.contains(':'))
    {
        // Keep leading registry hostnames like `npmjs.org` lowercase.
        clean
    } else if let Some(first) = clean.chars().next() {
        format!("{}{}", first.to_uppercase(), &clean[first.len_utf8()..])
    } else {
        clean
    };
    (display, severity)
}

fn collect_local_store_summary(root: &LpmRoot) -> (LocalStoreSummary, bool) {
    let (total_bytes, truncated) = measure_deduped_store_bytes(&root.store_root());
    match cache_prune::preview_for_profile(root) {
        Ok(Some(summary)) => {
            if summary.registry_corrupt {
                (
                    LocalStoreSummary {
                        total_bytes,
                        truncated,
                        unused_bytes: None,
                        unused_packages: None,
                        registry_warning: Some(
                            "Project registry needs attention; run `lpm cache prune` for details."
                                .to_string(),
                        ),
                    },
                    true,
                )
            } else if summary.registry_missing {
                let unused_packages = summary
                    .tombstones_pending
                    .saturating_add(summary.compat_islands_orphaned.len())
                    .saturating_add(summary.build_artifacts_orphaned.len());
                (
                    LocalStoreSummary {
                        total_bytes,
                        truncated,
                        unused_bytes: Some(summary.bytes_freed_or_eligible),
                        unused_packages: Some(unused_packages),
                        registry_warning: None,
                    },
                    true,
                )
            } else {
                let unused_packages = summary
                    .link_entries_orphaned
                    .len()
                    .saturating_add(summary.object_entries_orphaned.len())
                    .saturating_add(summary.compat_islands_orphaned.len())
                    .saturating_add(summary.build_artifacts_orphaned.len())
                    .saturating_add(summary.tombstones_pending);
                (
                    LocalStoreSummary {
                        total_bytes,
                        truncated,
                        unused_bytes: Some(summary.bytes_freed_or_eligible),
                        unused_packages: Some(unused_packages),
                        registry_warning: None,
                    },
                    true,
                )
            }
        }
        Ok(None) => (
            LocalStoreSummary {
                total_bytes,
                truncated,
                unused_bytes: None,
                unused_packages: None,
                registry_warning: Some(
                    "Local store is in use by another LPM process; refresh in a moment."
                        .to_string(),
                ),
            },
            false,
        ),
        Err(error) => (
            LocalStoreSummary {
                total_bytes,
                truncated,
                unused_bytes: None,
                unused_packages: None,
                registry_warning: Some(lpm_common::sanitize_server_text(&error.to_string(), 160)),
            },
            false,
        ),
    }
}

/// Computes the apparent deduplicated size of `store_dir` without following
/// symlinks or junctions (including the store root itself), deduplicating
/// hardlinked files (`nlink > 1`) by `(dev, ino)` on Unix. Returns
/// `(bytes, truncated)` when the walk hits its time or entry budget.
pub(crate) fn measure_deduped_store_bytes(store_dir: &Path) -> (u64, bool) {
    let Ok(root_meta) = std::fs::symlink_metadata(store_dir) else {
        return (0, false);
    };
    if lpm_common::is_symlink_or_junction(&root_meta) || !root_meta.is_dir() {
        return (0, false);
    }

    let deadline = Instant::now() + STORE_WALK_BUDGET;
    let mut total: u64 = 0;
    let mut visited_entries: usize = 0;
    #[cfg(unix)]
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut stack = vec![store_dir.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if Instant::now() >= deadline {
            return (total, true);
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited_entries += 1;
            if visited_entries > MAX_STORE_WALK_ENTRIES
                || (visited_entries.is_multiple_of(4096) && Instant::now() >= deadline)
            {
                return (total, true);
            }
            // Prefer `d_type` via `entry.file_type()` to skip symlinks and push
            // subdirectories without an extra `lstat` syscall.
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                #[cfg(windows)]
                if entry
                    .metadata()
                    .is_ok_and(|meta| lpm_common::is_symlink_or_junction(&meta))
                {
                    continue;
                }
                stack.push(entry.path());
            } else if ft.is_file() {
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    if meta.nlink() > 1 && !seen_inodes.insert((meta.dev(), meta.ino())) {
                        continue;
                    }
                }
                total = total.saturating_add(meta.len());
            }
        }
    }
    (total, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measure_deduped_store_bytes_deduplicates_hardlinks_and_skips_symlinks_including_root() {
        let dir = tempfile::tempdir().unwrap();
        let v3 = dir.path().join("v3");
        std::fs::create_dir_all(&v3).unwrap();
        let original = v3.join("blob.bin");
        std::fs::write(&original, vec![42u8; 4096]).unwrap();
        std::fs::write(v3.join("unique.bin"), vec![1u8; 1024]).unwrap();

        #[cfg(unix)]
        {
            std::fs::hard_link(&original, v3.join("blob-hardlink.bin")).unwrap();
            let outside = dir.path().join("outside.bin");
            std::fs::write(&outside, vec![7u8; 8192]).unwrap();
            std::os::unix::fs::symlink(&outside, v3.join("symlink.bin")).unwrap();

            let link_root = dir.path().join("store-link");
            std::os::unix::fs::symlink(&v3, &link_root).unwrap();
            assert_eq!(measure_deduped_store_bytes(&link_root), (0, false));
        }

        assert_eq!(measure_deduped_store_bytes(&v3), (5120, false));
    }

    #[test]
    fn safe_display_handle_masks_email_fallback_when_profile_username_is_missing() {
        assert_eq!(
            safe_display_handle(Some("neo"), Some("neo@lpm.dev")),
            Some("neo".to_string())
        );
        assert_eq!(
            safe_display_handle(None, Some("alice@example.com")),
            Some("a...e@example.com".to_string())
        );
        assert_eq!(safe_display_handle(None, None), None);
    }

    #[test]
    fn classify_status_text_handles_may_be_expired_and_preserves_hostnames() {
        assert_eq!(
            classify_status_text("authenticated", false),
            ("Authenticated".to_string(), ConnectionSeverity::Ok)
        );
        assert_eq!(
            classify_status_text(
                "found in .npmrc (may be expired — run `lpm login --npm` to verify)",
                false
            )
            .1,
            ConnectionSeverity::Warning
        );
        let (host_msg, sev) = classify_status_text("npmjs.org token expires in 3 days", false);
        assert_eq!(sev, ConnectionSeverity::Warning);
        assert!(host_msg.starts_with("npmjs.org "));
        assert_eq!(
            classify_status_text("token expired", false).1,
            ConnectionSeverity::Error
        );
    }

    #[test]
    fn is_auth_rejection_classifies_credential_failure_variants_only() {
        assert!(is_auth_rejection(&LpmError::AuthRequired));
        assert!(is_auth_rejection(&LpmError::SessionExpired));
        assert!(is_auth_rejection(&LpmError::EnvTokenRejected));
        assert!(is_auth_rejection(&LpmError::Http {
            status: 401,
            message: "unauthorized".to_string(),
        }));
        let transient = LpmError::Http {
            status: 503,
            message: "service unavailable".to_string(),
        };
        assert!(!is_auth_rejection(&transient));
    }
}
