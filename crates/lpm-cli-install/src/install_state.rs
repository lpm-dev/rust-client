//! Sync-safe install-state check shared by the top-of-main fast lane,
//! `install.rs`, and `dev.rs`. Single source of truth — never duplicate.
//!
//! extracted from `install.rs::is_install_up_to_date()`
//! and `dev.rs::compute_install_hash()` / `dev.rs::needs_install()`.

use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::UNIX_EPOCH;

use lpm_store::SecurityAnalysisPolicy;
use lpm_store::v2::{ObjectIntegrityPolicy, PlatformTuple};

/// Atomically publish rebuildable install state with owner-only Unix permissions.
/// Missing or invalid state requires validation again; recovery records retain
/// their separate durability guarantees.
fn write_state_file_owner_only(path: &Path, content: &[u8]) -> std::io::Result<()> {
    lpm_common::write_file_atomic_with_options(
        path,
        content,
        lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
    )
}

pub fn is_node_runtime_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn refresh_install_hash_node_runtime_fingerprint(
    project_dir: &Path,
    expected_dependency_engine_key: &str,
    runtime_fingerprint: Option<&str>,
) -> std::io::Result<bool> {
    if runtime_fingerprint.is_some_and(|value| !is_node_runtime_fingerprint(value)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid Node runtime fingerprint",
        ));
    }

    let path = project_dir.join(".lpm").join("install-hash");
    let original = lpm_common::read_text_file_capped(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
        .map_err(std::io::Error::other)?;
    let Some(updated) = replace_node_runtime_fingerprint(
        &original,
        expected_dependency_engine_key,
        runtime_fingerprint,
    ) else {
        return Ok(false);
    };
    if updated == original {
        return Ok(false);
    }

    if lpm_common::read_text_file_capped(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
        .map_err(std::io::Error::other)?
        != original
    {
        return Ok(false);
    }
    write_state_file_owner_only(&path, updated.as_bytes())?;
    Ok(true)
}

/// Refresh `.lpm/install-hash` after a metadata-only `[runtimes]` update to
/// `lpm.lock` when the recorded hash matches `pre_lock_content`. Leaves stale
/// or missing install-hash files untouched so a stale install is never falsely
/// marked fresh.
pub fn refresh_install_hash_after_lockfile_runtimes_sync(
    project_dir: &Path,
    lockfile_path: &Path,
    pre_lock_content: &str,
    post_lock_content: &str,
) -> std::io::Result<bool> {
    let Ok(pkg_content) = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) else {
        return Ok(false);
    };
    refresh_install_hash_after_manifest_and_lockfile_sync(
        project_dir,
        lockfile_path,
        &pkg_content,
        pre_lock_content,
        &pkg_content,
        post_lock_content,
    )
}

/// Refresh `.lpm/install-hash` after a post-install metadata reconciliation
/// updates `package.json` and/or `lpm.lock` without altering linked packages.
/// Leaves stale or missing install-hash files untouched so a stale install is
/// never falsely marked fresh.
pub fn refresh_install_hash_after_manifest_and_lockfile_sync(
    project_dir: &Path,
    lockfile_path: &Path,
    pre_pkg_content: &str,
    pre_lock_content: &str,
    post_pkg_content: &str,
    post_lock_content: &str,
) -> std::io::Result<bool> {
    let hash_path = project_dir.join(".lpm").join("install-hash");
    let original = match lpm_common::read_text_file_capped(
        &hash_path,
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => content,
        Err(_) => {
            return refresh_omit_install_state_after_manifest_and_lockfile_sync(
                project_dir,
                pre_pkg_content,
                pre_lock_content,
                post_pkg_content,
                post_lock_content,
            );
        }
    };
    let mut lines = original.lines();
    let Some(recorded_hash) = lines.next().map(str::trim) else {
        return Ok(false);
    };
    let mut linker_str = None;
    let mut integrity_str = None;
    let mut platform_str = None;
    let mut security_analysis_str = None;
    let mut dependency_engine_key = None;
    let mut recorded_pf = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("l:") {
            linker_str = Some(v);
        } else if let Some(v) = line.strip_prefix("i:") {
            integrity_str = Some(v);
        } else if let Some(v) = line.strip_prefix("p:") {
            platform_str = Some(v);
        } else if let Some(v) = line.strip_prefix("a:") {
            security_analysis_str = Some(v);
        } else if let Some(v) = line.strip_prefix("e:") {
            dependency_engine_key = Some(v);
        } else if let Some(v) = line.strip_prefix("pf:") {
            recorded_pf = Some(v);
        }
    }
    let Some(linker_mode) = linker_str.and_then(|s| lpm_linker::LinkerMode::parse_str(s).ok())
    else {
        return Ok(false);
    };
    let Some(integrity_policy) = integrity_str.and_then(ObjectIntegrityPolicy::parse) else {
        return Ok(false);
    };
    let Some(platform_raw) = platform_str else {
        return Ok(false);
    };
    let mut platform_parts = platform_raw.split('/');
    let (Some(os), Some(cpu), Some(libc), None) = (
        platform_parts.next(),
        platform_parts.next(),
        platform_parts.next(),
        platform_parts.next(),
    ) else {
        return Ok(false);
    };
    let platform = PlatformTuple {
        os: os.to_string(),
        cpu: cpu.to_string(),
        libc: (libc != "none").then(|| libc.to_string()),
    };
    let security_analysis_policy = match security_analysis_str {
        Some("enabled") => SecurityAnalysisPolicy::Enabled,
        Some("disabled") | None => SecurityAnalysisPolicy::Disabled,
        Some(_) => return Ok(false),
    };
    let Some(dependency_engine_key) = dependency_engine_key else {
        return Ok(false);
    };
    let store_version = lpm_store::StoreVersion::from_env();
    let pre_file_link_input = collect_file_link_manifest_input(
        project_dir,
        pre_pkg_content,
        store_version,
        LockRootPeerHint::FromContent(pre_lock_content),
    );
    let context = InstallHashContext {
        dependency_engine_key,
        security_analysis_policy,
    };
    let expected_old_hash = compute_install_hash_v10_streamed_with_manifests(
        pre_pkg_content,
        |hasher| hasher.update(pre_lock_content.as_bytes()),
        |hasher| pre_file_link_input.feed_to_hasher(hasher),
        linker_mode,
        integrity_policy,
        &platform,
        context,
    );
    if recorded_hash != expected_old_hash {
        return Ok(false);
    }
    let expected_old_pf =
        match effective_patched_dependencies_with_base(project_dir, pre_pkg_content) {
            EffectivePatchedDeps::None => None,
            EffectivePatchedDeps::InvalidManifest => return Ok(false),
            EffectivePatchedDeps::Entries(entries) => {
                let Some(hash) = hash_patched_dependencies_with_base(&entries) else {
                    return Ok(false);
                };
                Some(hash)
            }
        };
    if recorded_pf != expected_old_pf.as_deref() {
        return Ok(false);
    }
    let post_file_link_input = collect_file_link_manifest_input(
        project_dir,
        post_pkg_content,
        store_version,
        LockRootPeerHint::FromContent(post_lock_content),
    );
    let new_hash = compute_install_hash_v10_streamed_with_manifests(
        post_pkg_content,
        |hasher| hasher.update(post_lock_content.as_bytes()),
        |hasher| post_file_link_input.feed_to_hasher(hasher),
        linker_mode,
        integrity_policy,
        &platform,
        context,
    );
    let pkg_path = project_dir.join("package.json");
    let (post_pkg_ns, _) = mtime_ns_and_len(&pkg_path).unwrap_or((0, 0));
    let post_pkg_compact = SyncNoopFileStamp::from_path(&pkg_path)
        .map_or_else(|| "none".to_string(), SyncNoopFileStamp::format_compact);
    let (post_lock_ns, _) = mtime_ns_and_len(lockfile_path).unwrap_or((0, 0));
    let post_lock_compact = SyncNoopFileStamp::from_path(lockfile_path)
        .map_or_else(|| "none".to_string(), SyncNoopFileStamp::format_compact);

    let next_pf = match effective_patched_dependencies_with_base(project_dir, post_pkg_content) {
        EffectivePatchedDeps::None => None,
        EffectivePatchedDeps::InvalidManifest => return Ok(false),
        EffectivePatchedDeps::Entries(entries) => {
            let Some(hash) = hash_patched_dependencies_with_base(&entries) else {
                return Ok(false);
            };
            Some(hash)
        }
    };

    let mut updated = String::with_capacity(original.len() + 64);
    let mut wrote_pf = false;
    for (idx, line) in original.lines().enumerate() {
        if idx == 0 {
            updated.push_str(&new_hash);
            updated.push('\n');
            continue;
        }
        // Drop the stale sync-noop lockfile proof (`f:`) so the next install
        // refreshes it against the rewritten lockfile bytes, while preserving
        // security verification metadata (`q:`).
        if line.starts_with("f:") {
            continue;
        }
        if line.starts_with("pf:") {
            if let Some(pf) = &next_pf {
                updated.push_str("pf:");
                updated.push_str(pf);
                updated.push('\n');
                wrote_pf = true;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("m:")
            && let Some((pkg_ns, _)) = rest.split_once(':')
            && pkg_ns != "stale"
        {
            updated.push_str("m:");
            updated.push_str(&post_pkg_ns.to_string());
            updated.push(':');
            updated.push_str(&post_lock_ns.to_string());
            updated.push('\n');
            continue;
        }
        if let Some(rest) = line.strip_prefix("t:")
            && rest.contains(':')
        {
            updated.push_str("t:");
            updated.push_str(&post_pkg_compact);
            updated.push(':');
            updated.push_str(&post_lock_compact);
            updated.push('\n');
            continue;
        }
        updated.push_str(line);
        updated.push('\n');
    }
    if !wrote_pf && let Some(pf) = &next_pf {
        updated.push_str("pf:");
        updated.push_str(pf);
        updated.push('\n');
    }
    if updated == original {
        return Ok(false);
    }
    write_state_file_owner_only(&hash_path, updated.as_bytes())?;
    Ok(true)
}

/// Refresh `.lpm/install-hash` from a pre-uninstall snapshot after a clean
/// `lpm uninstall` updates `package.json`, `lpm.lock`, `node_modules`, and the
/// v2 ownership manifest in `linked` or `isolated` mode.
///
/// Fails closed (returns `Ok(false)` and leaves `.lpm/install-hash` absent) if
/// the pre-uninstall snapshot did not match `pre_pkg_content` + `pre_lock_content`,
/// used hoisted mode, or was missing required metadata.
#[allow(clippy::too_many_arguments)]
pub fn refresh_install_hash_from_snapshot_after_uninstall(
    project_dir: &Path,
    original: &str,
    lockfile_path: &Path,
    pre_pkg_content: &str,
    pre_lock_content: &str,
    post_pkg_content: &str,
    post_lock_content: &str,
) -> std::io::Result<bool> {
    let mut lines = original.lines();
    let Some(recorded_hash) = lines.next().map(str::trim) else {
        return Ok(false);
    };
    let mut linker_str = None;
    let mut integrity_str = None;
    let mut platform_str = None;
    let mut security_analysis_str = None;
    let mut dependency_engine_key = None;
    let mut recorded_pf = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("l:") {
            linker_str = Some(v);
        } else if let Some(v) = line.strip_prefix("i:") {
            integrity_str = Some(v);
        } else if let Some(v) = line.strip_prefix("p:") {
            platform_str = Some(v);
        } else if let Some(v) = line.strip_prefix("a:") {
            security_analysis_str = Some(v);
        } else if let Some(v) = line.strip_prefix("e:") {
            dependency_engine_key = Some(v);
        } else if let Some(v) = line.strip_prefix("pf:") {
            recorded_pf = Some(v);
        }
    }
    let Some(linker_mode) = linker_str.and_then(|s| lpm_linker::LinkerMode::parse_str(s).ok())
    else {
        return Ok(false);
    };
    if !matches!(
        linker_mode,
        lpm_linker::LinkerMode::Linked | lpm_linker::LinkerMode::Isolated
    ) {
        return Ok(false);
    }
    let Some(integrity_policy) = integrity_str.and_then(ObjectIntegrityPolicy::parse) else {
        return Ok(false);
    };
    let Some(platform_raw) = platform_str else {
        return Ok(false);
    };
    let mut platform_parts = platform_raw.split('/');
    let (Some(os), Some(cpu), Some(libc), None) = (
        platform_parts.next(),
        platform_parts.next(),
        platform_parts.next(),
        platform_parts.next(),
    ) else {
        return Ok(false);
    };
    let platform = PlatformTuple {
        os: os.to_string(),
        cpu: cpu.to_string(),
        libc: (libc != "none").then(|| libc.to_string()),
    };
    let security_analysis_policy = match security_analysis_str {
        Some("enabled") => SecurityAnalysisPolicy::Enabled,
        Some("disabled") | None => SecurityAnalysisPolicy::Disabled,
        Some(_) => return Ok(false),
    };
    let Some(dependency_engine_key) = dependency_engine_key else {
        return Ok(false);
    };
    let store_version = lpm_store::StoreVersion::from_env();
    let pre_file_link_input = collect_file_link_manifest_input(
        project_dir,
        pre_pkg_content,
        store_version,
        LockRootPeerHint::FromContent(pre_lock_content),
    );
    let context = InstallHashContext {
        dependency_engine_key,
        security_analysis_policy,
    };
    let expected_old_hash = compute_install_hash_v10_streamed_with_manifests(
        pre_pkg_content,
        |hasher| hasher.update(pre_lock_content.as_bytes()),
        |hasher| pre_file_link_input.feed_to_hasher(hasher),
        linker_mode,
        integrity_policy,
        &platform,
        context,
    );
    if recorded_hash != expected_old_hash {
        return Ok(false);
    }
    let expected_old_pf =
        match effective_patched_dependencies_with_base(project_dir, pre_pkg_content) {
            EffectivePatchedDeps::None => None,
            EffectivePatchedDeps::InvalidManifest => return Ok(false),
            EffectivePatchedDeps::Entries(entries) => {
                let Some(hash) = hash_patched_dependencies_with_base(&entries) else {
                    return Ok(false);
                };
                Some(hash)
            }
        };
    if recorded_pf != expected_old_pf.as_deref() {
        return Ok(false);
    }
    let same_content = pre_pkg_content == post_pkg_content && pre_lock_content == post_lock_content;
    let new_hash = if same_content {
        expected_old_hash
    } else {
        let post_file_link_input = collect_file_link_manifest_input(
            project_dir,
            post_pkg_content,
            store_version,
            LockRootPeerHint::FromContent(post_lock_content),
        );
        compute_install_hash_v10_streamed_with_manifests(
            post_pkg_content,
            |hasher| hasher.update(post_lock_content.as_bytes()),
            |hasher| post_file_link_input.feed_to_hasher(hasher),
            linker_mode,
            integrity_policy,
            &platform,
            context,
        )
    };
    let pkg_path = project_dir.join("package.json");
    let (post_pkg_ns, _) = mtime_ns_and_len(&pkg_path).unwrap_or((0, 0));
    let post_pkg_compact = SyncNoopFileStamp::from_path(&pkg_path)
        .map_or_else(|| "none".to_string(), SyncNoopFileStamp::format_compact);
    let (post_lock_ns, _) = mtime_ns_and_len(lockfile_path).unwrap_or((0, 0));
    let post_lock_compact = SyncNoopFileStamp::from_path(lockfile_path)
        .map_or_else(|| "none".to_string(), SyncNoopFileStamp::format_compact);
    let next_pf = if same_content {
        expected_old_pf
    } else {
        match effective_patched_dependencies_with_base(project_dir, post_pkg_content) {
            EffectivePatchedDeps::None => None,
            EffectivePatchedDeps::InvalidManifest => return Ok(false),
            EffectivePatchedDeps::Entries(entries) => {
                let Some(hash) = hash_patched_dependencies_with_base(&entries) else {
                    return Ok(false);
                };
                Some(hash)
            }
        }
    };

    let tracked_store =
        tracked_virtual_store_dir(project_dir, original, linker_mode, store_version);
    let project_nm = project_dir.join("node_modules");
    let next_dir_stamp = capture_install_dir_stamp(&project_nm, tracked_store.as_deref());
    let next_om_stamp = capture_ownership_manifest_stamp(project_dir, linker_mode);
    let next_sd_stamp =
        capture_install_subdir_stamp(project_dir, &project_nm, Some(post_pkg_content));

    let mut updated = String::with_capacity(original.len() + 128);
    let mut wrote_pf = false;
    let mut wrote_d = false;
    let mut wrote_om = false;
    let mut wrote_sd = false;
    for (idx, line) in original.lines().enumerate() {
        if idx == 0 {
            updated.push_str(&new_hash);
            updated.push('\n');
            continue;
        }
        if line.starts_with("f:") || line.starts_with("s:") {
            continue;
        }
        if line.starts_with("pf:") {
            if let Some(pf) = &next_pf {
                updated.push_str("pf:");
                updated.push_str(pf);
                updated.push('\n');
                wrote_pf = true;
            }
            continue;
        }
        if line.starts_with("d:") {
            if let Some(stamp) = &next_dir_stamp {
                updated.push_str("d:");
                updated.push_str(&stamp.format_value());
                updated.push('\n');
                wrote_d = true;
            }
            continue;
        }
        if line.starts_with("om:") {
            if let Some(stamp) = &next_om_stamp {
                updated.push_str("om:");
                updated.push_str(&stamp.format_value());
                updated.push('\n');
                wrote_om = true;
            }
            continue;
        }
        if line.starts_with("sd:") {
            if let Some(stamp) = &next_sd_stamp {
                updated.push_str("sd:");
                updated.push_str(&stamp.format_value());
                updated.push('\n');
                wrote_sd = true;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("m:")
            && let Some((pkg_ns, _)) = rest.split_once(':')
            && pkg_ns != "stale"
        {
            updated.push_str("m:");
            updated.push_str(&post_pkg_ns.to_string());
            updated.push(':');
            updated.push_str(&post_lock_ns.to_string());
            updated.push('\n');
            continue;
        }
        if let Some(rest) = line.strip_prefix("t:")
            && rest.contains(':')
        {
            updated.push_str("t:");
            updated.push_str(&post_pkg_compact);
            updated.push(':');
            updated.push_str(&post_lock_compact);
            updated.push('\n');
            continue;
        }
        updated.push_str(line);
        updated.push('\n');
    }
    if !wrote_pf && let Some(pf) = &next_pf {
        updated.push_str("pf:");
        updated.push_str(pf);
        updated.push('\n');
    }
    if !wrote_d && let Some(stamp) = &next_dir_stamp {
        updated.push_str("d:");
        updated.push_str(&stamp.format_value());
        updated.push('\n');
    }
    if !wrote_om && let Some(stamp) = &next_om_stamp {
        updated.push_str("om:");
        updated.push_str(&stamp.format_value());
        updated.push('\n');
    }
    if !wrote_sd && let Some(stamp) = &next_sd_stamp {
        updated.push_str("sd:");
        updated.push_str(&stamp.format_value());
        updated.push('\n');
    }
    let hash_dir = project_dir.join(".lpm");
    std::fs::create_dir_all(&hash_dir)?;
    write_state_file_owner_only(&hash_dir.join("install-hash"), updated.as_bytes())?;
    Ok(true)
}

fn refresh_omit_install_state_after_manifest_and_lockfile_sync(
    project_dir: &Path,
    pre_pkg_content: &str,
    pre_lock_content: &str,
    post_pkg_content: &str,
    post_lock_content: &str,
) -> std::io::Result<bool> {
    let path = omit_install_state_path(project_dir);
    let Ok(raw) = lpm_common::read_file_capped(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES) else {
        return Ok(false);
    };
    let Ok(mut state) = serde_json::from_slice::<OmitInstallState>(&raw) else {
        return Ok(false);
    };
    let Ok(linker_mode) = lpm_linker::LinkerMode::parse_str(&state.linker) else {
        return Ok(false);
    };
    let store_version = lpm_store::StoreVersion::from_env();
    let expected_old_pf = patched_dependencies_fingerprint(project_dir, pre_pkg_content);
    if state.patch_fingerprint != expected_old_pf {
        return Ok(false);
    }
    let candidate_policies = [
        (ObjectIntegrityPolicy::Tree, SecurityAnalysisPolicy::Enabled),
        (
            ObjectIntegrityPolicy::Tree,
            SecurityAnalysisPolicy::Disabled,
        ),
        (
            ObjectIntegrityPolicy::Source,
            SecurityAnalysisPolicy::Enabled,
        ),
        (
            ObjectIntegrityPolicy::Source,
            SecurityAnalysisPolicy::Disabled,
        ),
    ];
    let Some((object_integrity_policy, security_analysis_policy)) = candidate_policies
        .into_iter()
        .find(|&(integrity_policy, analysis_policy)| {
            compute_project_install_fingerprint(
                project_dir,
                pre_pkg_content,
                pre_lock_content,
                linker_mode,
                integrity_policy,
                analysis_policy,
                store_version,
            ) == state.install_hash
        })
    else {
        return Ok(false);
    };
    state.install_hash = compute_project_install_fingerprint(
        project_dir,
        post_pkg_content,
        post_lock_content,
        linker_mode,
        object_integrity_policy,
        security_analysis_policy,
        store_version,
    );
    state.patch_fingerprint = patched_dependencies_fingerprint(project_dir, post_pkg_content);
    let Ok(bytes) = serde_json::to_vec(&state) else {
        return Ok(false);
    };
    lpm_common::write_file_atomic_with_options(
        &path,
        &bytes,
        lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
    )?;
    Ok(true)
}

fn replace_node_runtime_fingerprint(
    content: &str,
    expected_dependency_engine_key: &str,
    runtime_fingerprint: Option<&str>,
) -> Option<String> {
    let mut updated = String::with_capacity(content.len() + 72);
    let mut saw_engine_key = false;
    let mut saw_runtime_fingerprint = false;
    let fingerprint = runtime_fingerprint.unwrap_or("none");

    for line in content.lines() {
        if let Some(key) = line.strip_prefix("e:") {
            if saw_engine_key || key != expected_dependency_engine_key {
                return None;
            }
            saw_engine_key = true;
        }

        if line.starts_with("n:") {
            if saw_runtime_fingerprint {
                return None;
            }
            saw_runtime_fingerprint = true;
            updated.push_str("n:");
            updated.push_str(fingerprint);
        } else {
            updated.push_str(line);
        }
        updated.push('\n');
    }

    if !saw_engine_key {
        return None;
    }
    if !saw_runtime_fingerprint {
        updated.push_str("n:");
        updated.push_str(fingerprint);
        updated.push('\n');
    }
    Some(updated)
}

/// Result of checking install state.
pub struct InstallState {
    /// Whether the project's install is up to date.
    pub up_to_date: bool,
    /// SHA-256 hex digest of `package.json + "\0" + lpm.lock`.
    /// `None` only when package.json doesn't exist or can't be read from disk.
    /// `Some` when the file exists and is readable — even if the content is
    /// invalid JSON or fails typed parsing. This distinction matters for
    /// `dev.rs::needs_install()`: `None` → "nothing to install" (no manifest),
    /// `Some` + `!up_to_date` → "needs install" (triggers full pipeline which
    /// surfaces any parse errors).
    pub hash: Option<String>,
}

/// Schema tag prefix baked into every install-hash. Bump when the install
/// pipeline's semantics change in a way that makes a previously up-to-date
/// project NOT up to date under the new rules — even if the manifest and
/// lockfile bytes are identical.
///
/// History:
/// - `v1`: original hash (pkg + lock).
/// - `v2`: resolved `devDependencies` also participate in install freshness.
/// - `v3`: file:/link: directory dependency manifests participate in freshness.
/// - `v4`: root link targets participate in freshness.
/// - `v5`: workspace member manifests participate in freshness.
/// - `v6`: resolved linker mode participates in freshness.
/// - `v7`: v2 object integrity policy participates in freshness.
/// - `v8`: host platform tuple participates in freshness.
/// - `v9`: dependency-engine policy participates when the lockfile contains
///   dependency `engines.node` constraints. Unconstrained projects retain
///   their v8 hash so the common path does not churn install state.
//
// **v6 — linker mode folds into the hash.** Pre-v6 the install-hash
// only keyed off manifest/lock content, so a post-install change to
// `LPM_LINKER` or `~/.lpm/config.toml > linker` left the hash matching
// and the "up to date" fast-exit fired — silently leaving the project
// on the prior layout with no re-link. v6 includes the resolved linker
// mode (via `compute_install_hash_v6`) AND the install-hash file gains
// an `l:<linked|isolated|hoisted>` line so the mtime fast path can detect a
// linker change without recomputing the full hash. Same upgrade
// posture as v3→v4→v5: existing v5 hashes mismatch on first read and
// trigger one full re-resolve, after which the v6 cache is warm.
//
// **v7 — v2 object integrity policy folds into the hash.** Pre-v7,
// switching from `source` to `tree` integrity could leave a warm bare
// install exiting before reusable v2 objects were checked with the
// stricter tree policy. v7 also adds an `i:<source|tree>` install-hash
// line so the mtime fast path detects the same flip without rehashing.
//
// **v8 — host platform tuple folds into the hash.** Pre-v8, a project
// cache moved between OS/CPU/libc environments could fast-exit before
// platform-specific optional dependency filtering ran. v8 also adds a
// `p:<os>/<cpu>/<libc>` install-hash line so the mtime fast path detects
// the same host change without recomputing the full hash.
//
// **v9 — dependency-engine context folds into constrained hashes.** A
// lockfile containing dependency `engines.node` constraints is interpreted
// against both engine strictness and the effective Node version. v9 layers
// that context over the v8 base hash and records an `e:<key>` line so both
// the full and mtime freshness paths rerun when either value changes. The
// `none` key returns the v8 hash to preserve warm state for unconstrained
// projects.
const INSTALL_HASH_SCHEMA_TAG: &[u8] = b"lpm-install-hash-v8\x00";

/// Compute the install hash from raw file contents — back-compat shim
/// that defaults file/link bytes to empty AND linker mode to the
/// active default. Used by test fixtures and `dev.rs`'s
/// deterministic-hash unit tests where the linker is not under test.
/// Production callers use [`compute_install_hash_v8`] directly.
///
/// flipped [`lpm_linker::LinkerMode::default`] from Isolated to
/// Hoisted; this shim follows the flip so callers expecting "the hash
/// for a default install" get the post-4f shape.
pub fn compute_install_hash(pkg_content: &str, lock_content: &str) -> String {
    compute_install_hash_v10(
        pkg_content,
        lock_content,
        &[],
        lpm_linker::LinkerMode::default(),
        ObjectIntegrityPolicy::Source,
        &PlatformTuple::current(),
        InstallHashContext::default(),
    )
}

/// Same shape as [`compute_install_hash_v8`] minus the linker and
/// integrity-policy args —
/// retained ONLY to keep the v3 name available to callers that
/// explicitly want the active default. Behaves identically to
/// `compute_install_hash_v8(..., LinkerMode::default(),
/// ObjectIntegrityPolicy::Source, PlatformTuple::current())`. New code
/// should call `compute_install_hash_v8` and pass the resolved mode,
/// policy, and platform tuple.
pub fn compute_install_hash_v3(
    pkg_content: &str,
    lock_content: &str,
    file_link_manifests: &[u8],
) -> String {
    compute_install_hash_v10(
        pkg_content,
        lock_content,
        file_link_manifests,
        lpm_linker::LinkerMode::default(),
        ObjectIntegrityPolicy::Source,
        &PlatformTuple::current(),
        InstallHashContext::default(),
    )
}

/// Back-compat shim for callers that only key on the linker dimension.
/// New production code should call [`compute_install_hash_v8`] and pass
/// the resolved object integrity policy and platform tuple.
pub fn compute_install_hash_v6(
    pkg_content: &str,
    lock_content: &str,
    file_link_manifests: &[u8],
    linker_mode: lpm_linker::LinkerMode,
) -> String {
    compute_install_hash_v10(
        pkg_content,
        lock_content,
        file_link_manifests,
        linker_mode,
        ObjectIntegrityPolicy::Source,
        &PlatformTuple::current(),
        InstallHashContext::default(),
    )
}

/// Back-compat shim for callers that pass the resolved linker and object
/// integrity policy but not an explicit platform tuple.
pub fn compute_install_hash_v7(
    pkg_content: &str,
    lock_content: &str,
    file_link_manifests: &[u8],
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
) -> String {
    compute_install_hash_v10(
        pkg_content,
        lock_content,
        file_link_manifests,
        linker_mode,
        object_integrity_policy,
        &PlatformTuple::current(),
        InstallHashContext::default(),
    )
}

/// Full install hash with manifest content + lockfile + file/link
/// manifests + resolved linker mode + resolved v2 object integrity
/// policy + current host platform tuple folded in.
///
/// Including linker in the hash closes the post-install env/config
/// freshness gap: if a user runs `lpm install` once with the default
/// isolated layout and then sets `LPM_LINKER=hoisted`, pre-v6 the hash
/// stayed the same and the "up to date" fast-exit fired — leaving
/// the project on isolated despite the requested switch. v6 keys the
/// hash on the resolved linker so any flip invalidates the cache.
/// Including integrity policy does the same for `source` ↔ `tree`
/// switches. Including the platform tuple forces a re-run when a cached
/// project moves between OS/CPU/libc environments.
///
/// `pkg_content` and each manifest in `file_link_manifests` count as
/// [`manifest_for_install_hash`] reads them, so editing a script no install
/// step runs leaves the hash unchanged.
///
/// Order discipline: `schema_tag || pkg || \0 || lock || \0 || flb ||
/// \0 || linker || \0 || integrity_policy || \0 || platform`. Each
/// section is separated by an explicit `\0` domain separator so a future
/// caller can't construct an ambiguous input.
/// The linker byte is the canonical string from [`lpm_linker::LinkerMode::as_str`]
/// (`"isolated"` or `"hoisted"`).
pub fn compute_install_hash_v8(
    pkg_content: &str,
    lock_content: &str,
    file_link_manifests: &[u8],
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
) -> String {
    compute_install_hash_v8_streamed(
        pkg_content,
        |hasher| hasher.update(lock_content.as_bytes()),
        file_link_manifests,
        linker_mode,
        object_integrity_policy,
        platform,
    )
}

pub fn compute_install_hash_v8_streamed(
    pkg_content: &str,
    feed_lock: impl FnOnce(&mut Sha256),
    file_link_manifests: &[u8],
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
) -> String {
    compute_install_hash_v8_streamed_with_manifests(
        pkg_content,
        feed_lock,
        |hasher| hasher.update(file_link_manifests),
        linker_mode,
        object_integrity_policy,
        platform,
    )
}

fn compute_install_hash_v8_streamed_with_manifests(
    pkg_content: &str,
    feed_lock: impl FnOnce(&mut Sha256),
    feed_manifests: impl FnOnce(&mut Sha256),
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(INSTALL_HASH_SCHEMA_TAG);
    hasher.update(manifest_for_install_hash(pkg_content.as_bytes()));
    hasher.update(b"\x00"); // domain separator prevents "ab"+"cd" == "abc"+"d"
    feed_lock(&mut hasher);
    hasher.update(b"\x00");
    feed_manifests(&mut hasher);
    hasher.update(b"\x00");
    hasher.update(linker_mode.as_str().as_bytes());
    hasher.update(b"\x00");
    hasher.update(object_integrity_policy.as_str().as_bytes());
    hasher.update(b"\x00");
    hasher.update(platform_tuple_key(platform).as_bytes());
    hex::encode(hasher.finalize())
}

pub fn compute_install_hash_v9(
    pkg_content: &str,
    lock_content: &str,
    file_link_manifests: &[u8],
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    dependency_engine_key: &str,
) -> String {
    compute_install_hash_v9_streamed(
        pkg_content,
        |hasher| hasher.update(lock_content.as_bytes()),
        file_link_manifests,
        linker_mode,
        object_integrity_policy,
        platform,
        dependency_engine_key,
    )
}

pub fn compute_install_hash_v9_streamed(
    pkg_content: &str,
    feed_lock: impl FnOnce(&mut Sha256),
    file_link_manifests: &[u8],
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    dependency_engine_key: &str,
) -> String {
    compute_install_hash_v9_streamed_with_manifests(
        pkg_content,
        feed_lock,
        |hasher| hasher.update(file_link_manifests),
        linker_mode,
        object_integrity_policy,
        platform,
        dependency_engine_key,
    )
}

fn compute_install_hash_v9_streamed_with_manifests(
    pkg_content: &str,
    feed_lock: impl FnOnce(&mut Sha256),
    feed_manifests: impl FnOnce(&mut Sha256),
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    dependency_engine_key: &str,
) -> String {
    let base = compute_install_hash_v8_streamed_with_manifests(
        pkg_content,
        feed_lock,
        feed_manifests,
        linker_mode,
        object_integrity_policy,
        platform,
    );
    if dependency_engine_key == "none" {
        return base;
    }

    let mut hasher = Sha256::new();
    hasher.update(b"lpm-install-hash-v9-dependency-engines\x00");
    hasher.update(base.as_bytes());
    hasher.update(b"\x00");
    hasher.update(dependency_engine_key.as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Clone, Copy, Debug)]
pub struct InstallHashContext<'a> {
    pub dependency_engine_key: &'a str,
    pub security_analysis_policy: SecurityAnalysisPolicy,
}

impl Default for InstallHashContext<'static> {
    fn default() -> Self {
        Self {
            dependency_engine_key: "none",
            security_analysis_policy:
                crate::source_analysis_config::DEFAULT_SECURITY_ANALYSIS_POLICY,
        }
    }
}

pub fn compute_install_hash_v10(
    pkg_content: &str,
    lock_content: &str,
    file_link_manifests: &[u8],
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    context: InstallHashContext<'_>,
) -> String {
    compute_install_hash_v10_streamed(
        pkg_content,
        |hasher| hasher.update(lock_content.as_bytes()),
        file_link_manifests,
        linker_mode,
        object_integrity_policy,
        platform,
        context,
    )
}

pub fn compute_install_hash_v10_streamed(
    pkg_content: &str,
    feed_lock: impl FnOnce(&mut Sha256),
    file_link_manifests: &[u8],
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    context: InstallHashContext<'_>,
) -> String {
    compute_install_hash_v10_streamed_with_manifests(
        pkg_content,
        feed_lock,
        |hasher| hasher.update(file_link_manifests),
        linker_mode,
        object_integrity_policy,
        platform,
        context,
    )
}

pub fn compute_install_hash_v10_streamed_with_manifests(
    pkg_content: &str,
    feed_lock: impl FnOnce(&mut Sha256),
    feed_manifests: impl FnOnce(&mut Sha256),
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    context: InstallHashContext<'_>,
) -> String {
    let base = compute_install_hash_v9_streamed_with_manifests(
        pkg_content,
        feed_lock,
        feed_manifests,
        linker_mode,
        object_integrity_policy,
        platform,
        context.dependency_engine_key,
    );
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-install-hash-v10-source-analysis\0");
    hasher.update(base.as_bytes());
    hasher.update(b"\0");
    hasher.update(context.security_analysis_policy.as_str().as_bytes());
    hex::encode(hasher.finalize())
}

/// Whether an install step reads the script `name`: a lifecycle phase
/// `lpm install` runs for the project and its workspace members, or a
/// dependency phase its script policy blocks or runs for local packages.
fn install_reads_script(name: &str) -> bool {
    crate::commands::root_lifecycle::is_install_lifecycle_script(name)
        || lpm_security::SecurityPolicy::is_blocked_script(name)
}

/// Which role a `package.json` plays in an importer's install-freshness hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestHashRole {
    /// The importer's own `package.json`.
    Own,
    /// An unrelated workspace member's `package.json` in the shared workspace
    /// snapshot. `keep_version` is true when any importer references this
    /// member by a version-sensitive spec (such as `^1.0.0`,
    /// `workspace:1.2.0`, an aliased workspace range, or a catalog range).
    WorkspaceMember { keep_version: bool },
    /// A workspace member that the current importer transitively depends on.
    /// Keeps runtime `dependencies` and `optionalDependencies` while still
    /// stripping `devDependencies` and display metadata.
    UpstreamWorkspaceMember { keep_version: bool },
    /// The workspace root's `package.json` as seen by workspace members.
    /// `keep_root_deps` is true when any override/resolution value uses a
    /// `$dep` reference or when the member can consume root peer providers;
    /// `keep_version` is true when a member references the named root via a
    /// version-sensitive spec.
    WorkspaceRoot {
        keep_root_deps: bool,
        keep_version: bool,
    },
    /// A `file:` or `link:` local directory dependency outside workspace
    /// members (its version and dependencies matter directly).
    LocalFolder,
}

const DISPLAY_METADATA_FIELDS: &[&str] = &[
    "description",
    "keywords",
    "homepage",
    "bugs",
    "repository",
    "author",
    "contributors",
    "maintainers",
    "funding",
    "license",
    "licence",
    "licenses",
    "readme",
    "readmeFilename",
];

/// `manifest` as install freshness reads it: its JSON value without the
/// `scripts` no install step reads, display metadata, or unrelated policy
/// keys, so editing a `dev` or `build` script, bumping a standalone package's
/// `version`, or reformatting the file leaves an install up to date. Anything
/// that isn't a JSON object, such as `pnpm-workspace.yaml`, is read as
/// written.
pub fn manifest_for_install_hash(manifest: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    manifest_for_install_hash_with_role(manifest, ManifestHashRole::Own)
}

fn manifest_for_install_hash_with_role(
    manifest: &[u8],
    role: ManifestHashRole,
) -> std::borrow::Cow<'_, [u8]> {
    let json = manifest.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(manifest);
    let Ok(serde_json::Value::Object(mut document)) = serde_json::from_slice(json) else {
        return std::borrow::Cow::Borrowed(manifest);
    };
    if let Some(serde_json::Value::Object(scripts)) = document.get_mut("scripts") {
        scripts.retain(|name, _| install_reads_script(name));
        if scripts.is_empty() {
            document.shift_remove("scripts");
        }
    }
    // The dependency-skills fingerprint covers `lpm.skills` and
    // `lpm.verifyDepsBeforeRun` only governs script preflight; neither changes
    // the resolved dependency graph. For non-local-folder roles,
    // `lpm.minimumReleaseAgeExclude` is covered separately by release-age
    // freshness so toggling exclusions doesn't invalidate `lpm verify`.
    let strip_release_age_exclude = !matches!(role, ManifestHashRole::LocalFolder);
    if let Some(serde_json::Value::Object(lpm)) = document.get_mut("lpm") {
        let removed_skills = lpm.shift_remove("skills").is_some();
        let removed_verify = lpm
            .shift_remove(crate::verify_deps_config::VERIFY_DEPS_BEFORE_RUN_JSON_KEY)
            .is_some();
        let removed_release_age_exclude =
            strip_release_age_exclude && lpm.shift_remove("minimumReleaseAgeExclude").is_some();
        if (removed_skills || removed_verify || removed_release_age_exclude) && lpm.is_empty() {
            document.shift_remove("lpm");
        }
    }
    if !matches!(role, ManifestHashRole::LocalFolder) {
        for field in DISPLAY_METADATA_FIELDS {
            document.shift_remove(*field);
        }
    }
    let strip_version = match role {
        ManifestHashRole::Own => true,
        ManifestHashRole::WorkspaceMember { keep_version }
        | ManifestHashRole::UpstreamWorkspaceMember { keep_version }
        | ManifestHashRole::WorkspaceRoot { keep_version, .. } => !keep_version,
        ManifestHashRole::LocalFolder => false,
    };
    if strip_version {
        document.shift_remove("version");
    }
    match role {
        ManifestHashRole::Own | ManifestHashRole::LocalFolder => {}
        ManifestHashRole::UpstreamWorkspaceMember { .. } => {
            document.shift_remove("devDependencies");
        }
        ManifestHashRole::WorkspaceMember { .. } => {
            document.shift_remove("dependencies");
            document.shift_remove("devDependencies");
            document.shift_remove("optionalDependencies");
        }
        ManifestHashRole::WorkspaceRoot { keep_root_deps, .. } => {
            if !keep_root_deps {
                document.shift_remove("dependencies");
                document.shift_remove("devDependencies");
                document.shift_remove("optionalDependencies");
            }
        }
    }
    match serde_json::to_vec(&document) {
        Ok(canonical) => std::borrow::Cow::Owned(canonical),
        Err(_) => std::borrow::Cow::Borrowed(manifest),
    }
}

fn platform_tuple_key(platform: &PlatformTuple) -> String {
    let libc = platform.libc.as_deref().unwrap_or("none");
    let mut key = String::with_capacity(platform.os.len() + platform.cpu.len() + libc.len() + 2);
    key.push_str(&platform.os);
    key.push('/');
    key.push_str(&platform.cpu);
    key.push('/');
    key.push_str(libc);
    key
}

/// collect file:/link: directory dep
/// `package.json` bytes for the install-hash freshness signal.
///
/// Walks the consumer's package.json `dependencies` /
/// `devDependencies` / `peerDependencies` / `optionalDependencies` for
/// `file:` and `link:` specifiers pointing at directories (file:
/// tarballs are skipped — their content is integrity-locked elsewhere
/// in the install pipeline; only directory sources have mutable
/// content that can drift between installs).
///
/// For each directory dep:
///   1. Realpath the source against `project_dir`.
///   2. Read its `package.json` content.
///   3. Recurse into the source's own file:/link: directory deps,
///      bounded at depth 3 with realpath cycle-detect.
///
/// Returns a deterministically-ordered byte buffer:
/// `path1 || \0 || pkg1 || \0 || path2 || \0 || pkg2 || \0 || …`
/// where paths are SORTED by realpath byte order. Empty for projects
/// without local-source deps (the common case — keeps the v2 hash
/// hot path semantically unchanged).
///
/// Errors silently degrade to skipping the offending entry — an
/// unparseable manifest, a missing source dir, or a JSON shape that
/// doesn't have a deps map all return empty bytes for that node.
/// The trade-off: a corrupted local-source manifest doesn't block the
/// up-to-date check; the install pipeline downstream still surfaces
/// the corruption with a typed error.
///
/// Depth bound matches umbrella prepare-runner posture: 3.
/// Realpath cycle-detect prevents `A → B → A` infinite loops.
pub enum FileLinkManifestBytes {
    Shared(std::sync::Arc<crate::workspace_discovery_cache::WorkspaceFreshnessSnapshot>),
    Owned(Vec<u8>),
}

impl AsRef<[u8]> for FileLinkManifestBytes {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Shared(snapshot) => &snapshot.flattened,
            Self::Owned(bytes) => bytes,
        }
    }
}

impl FileLinkManifestBytes {
    fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Shared(snapshot) => snapshot.flattened.clone(),
            Self::Owned(bytes) => bytes,
        }
    }
}

#[inline]
fn may_contain_local_source_specifier(pkg_content: &str) -> bool {
    pkg_content.contains("file:")
        || pkg_content.contains("link:")
        || pkg_content.contains("workspace:.")
        || pkg_content.contains("\\u")
        || package_json_has_bare_local_dep(pkg_content)
}

/// Whether a projected importer lockfile TOML indicates that the importer
/// consumes workspace-root peer providers or ambient peer installs.
pub fn lock_content_uses_root_peer_providers(lock_content: &str) -> bool {
    lock_content.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with("workspace-root-peer-providers-fingerprint =")
            || (trimmed.starts_with("ambient-peer-installs =")
                && trimmed != "ambient-peer-installs = []")
    })
}

/// Streamable representation of an importer's workspace + local-folder
/// freshness manifests that hashes per-importer overlay deltas directly
/// against the shared workspace snapshot without copying O(N) snapshot bytes.
pub struct FileLinkManifestInput {
    workspace_snapshot:
        std::sync::Arc<crate::workspace_discovery_cache::WorkspaceFreshnessSnapshot>,
    overrides: Vec<(std::path::PathBuf, std::sync::Arc<[u8]>)>,
    copies_suffix: Vec<u8>,
}

impl FileLinkManifestInput {
    pub fn feed_to_hasher(&self, hasher: &mut Sha256) {
        let flattened = self.workspace_snapshot.flattened.as_slice();
        if self.overrides.is_empty() {
            hasher.update(flattened);
        } else {
            let ws_entries = &self.workspace_snapshot.entries;
            let offsets = &self.workspace_snapshot.entry_offsets;
            let mut cursor = 0usize;
            let mut wi_floor = 0usize;
            for (ov_path, ov_content) in &self.overrides {
                match ws_entries[wi_floor..].binary_search_by(|(ws_path, _)| ws_path.cmp(ov_path)) {
                    Ok(rel) => {
                        let idx = wi_floor + rel;
                        let (start, end) = offsets[idx];
                        if start > cursor {
                            hasher.update(&flattened[cursor..start]);
                        }
                        feed_manifest_wire_entry(hasher, ov_path, ov_content);
                        cursor = end;
                        wi_floor = idx + 1;
                    }
                    Err(rel) => {
                        let idx = wi_floor + rel;
                        let insert_at = if idx < offsets.len() {
                            offsets[idx].0
                        } else {
                            flattened.len()
                        };
                        if insert_at > cursor {
                            hasher.update(&flattened[cursor..insert_at]);
                        }
                        feed_manifest_wire_entry(hasher, ov_path, ov_content);
                        cursor = insert_at;
                        wi_floor = idx;
                    }
                }
            }
            if cursor < flattened.len() {
                hasher.update(&flattened[cursor..]);
            }
        }
        if !self.copies_suffix.is_empty() {
            hasher.update(&self.copies_suffix);
        }
    }

    pub fn into_bytes(self) -> FileLinkManifestBytes {
        if self.overrides.is_empty() && self.copies_suffix.is_empty() {
            return FileLinkManifestBytes::Shared(self.workspace_snapshot);
        }
        let flattened = self.workspace_snapshot.flattened.as_slice();
        let extra_capacity = self
            .overrides
            .iter()
            .fold(0usize, |total, (path, content)| {
                total
                    .saturating_add(path.as_os_str().as_encoded_bytes().len())
                    .saturating_add(content.len())
                    .saturating_add(2)
            });
        let mut out = Vec::with_capacity(
            flattened
                .len()
                .saturating_add(extra_capacity)
                .saturating_add(self.copies_suffix.len()),
        );
        if self.overrides.is_empty() {
            out.extend_from_slice(flattened);
        } else {
            let ws_entries = &self.workspace_snapshot.entries;
            let offsets = &self.workspace_snapshot.entry_offsets;
            let mut cursor = 0usize;
            let mut wi_floor = 0usize;
            for (ov_path, ov_content) in &self.overrides {
                match ws_entries[wi_floor..].binary_search_by(|(ws_path, _)| ws_path.cmp(ov_path)) {
                    Ok(rel) => {
                        let idx = wi_floor + rel;
                        let (start, end) = offsets[idx];
                        if start > cursor {
                            out.extend_from_slice(&flattened[cursor..start]);
                        }
                        append_manifest_wire_entry(&mut out, ov_path, ov_content);
                        cursor = end;
                        wi_floor = idx + 1;
                    }
                    Err(rel) => {
                        let idx = wi_floor + rel;
                        let insert_at = if idx < offsets.len() {
                            offsets[idx].0
                        } else {
                            flattened.len()
                        };
                        if insert_at > cursor {
                            out.extend_from_slice(&flattened[cursor..insert_at]);
                        }
                        append_manifest_wire_entry(&mut out, ov_path, ov_content);
                        cursor = insert_at;
                        wi_floor = idx;
                    }
                }
            }
            if cursor < flattened.len() {
                out.extend_from_slice(&flattened[cursor..]);
            }
        }
        if !self.copies_suffix.is_empty() {
            out.extend_from_slice(&self.copies_suffix);
        }
        FileLinkManifestBytes::Owned(out)
    }
}

#[derive(Clone, Copy)]
pub enum LockRootPeerHint<'a> {
    None,
    Known(bool),
    FromContent(&'a str),
}

impl LockRootPeerHint<'_> {
    fn uses_root_peer_providers(self) -> Option<bool> {
        match self {
            Self::None => None,
            Self::Known(value) => Some(value),
            Self::FromContent(content) => Some(lock_content_uses_root_peer_providers(content)),
        }
    }
}

pub fn collect_file_link_manifest_bytes_shared(
    project_dir: &std::path::Path,
    pkg_content: &str,
    store_version: lpm_store::StoreVersion,
) -> FileLinkManifestBytes {
    collect_file_link_manifest_input_with(
        project_dir,
        pkg_content,
        store_version,
        CopyFingerprints::Current,
        LockRootPeerHint::None,
    )
    .into_bytes()
}

pub fn collect_file_link_manifest_input(
    project_dir: &std::path::Path,
    pkg_content: &str,
    store_version: lpm_store::StoreVersion,
    lock_root_peer_hint: LockRootPeerHint<'_>,
) -> FileLinkManifestInput {
    collect_file_link_manifest_input_with(
        project_dir,
        pkg_content,
        store_version,
        CopyFingerprints::Current,
        lock_root_peer_hint,
    )
}

/// [`collect_file_link_manifest_input`] for the record an install writes once
/// it has linked: each copied folder's fingerprint is the one its copy was
/// made from (see [`note_copied_local_folder`]), so an edit made while the
/// install ran leaves the next one out of date.
pub fn collect_installed_file_link_manifest_input(
    project_dir: &std::path::Path,
    pkg_content: &str,
    store_version: lpm_store::StoreVersion,
    lock_root_peer_hint: LockRootPeerHint<'_>,
) -> FileLinkManifestInput {
    collect_file_link_manifest_input_with(
        project_dir,
        pkg_content,
        store_version,
        CopyFingerprints::AsCopied,
        lock_root_peer_hint,
    )
}

#[cfg(test)]
pub fn collect_installed_file_link_manifest_bytes(
    project_dir: &std::path::Path,
    pkg_content: &str,
    store_version: lpm_store::StoreVersion,
) -> FileLinkManifestBytes {
    collect_installed_file_link_manifest_input(
        project_dir,
        pkg_content,
        store_version,
        LockRootPeerHint::None,
    )
    .into_bytes()
}

/// Which state of a copied folder its freshness bytes record.
#[derive(Clone, Copy)]
enum CopyFingerprints {
    /// The folder as it is now.
    Current,
    /// The folder as this command's installs copied it, where one did.
    AsCopied,
}

/// A project's copy of a local folder, as canonical (project, folder).
type CopiedFolderKey = (std::path::PathBuf, std::path::PathBuf);

/// The fingerprint of the files each project's store copy of each local
/// folder holds, as that project's current install made it. Keyed by
/// project too: two projects of one recursive install can copy one folder
/// before and after it changes.
fn copied_local_folders_registry()
-> std::sync::MutexGuard<'static, std::collections::HashMap<CopiedFolderKey, Option<String>>> {
    static REGISTRY: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<CopiedFolderKey, Option<String>>>,
    > = std::sync::LazyLock::new(Default::default);
    REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn copied_folder_key(project_dir: &std::path::Path, folder: &std::path::Path) -> CopiedFolderKey {
    let canonical = crate::workspace_discovery_cache::canonicalize_or_original;
    (canonical(project_dir), canonical(folder))
}

/// Record that the install of `project_dir` linked the store copy of the
/// local folder `folder` made from the files whose fingerprint is
/// `fingerprint`.
pub fn note_copied_local_folder(
    project_dir: &std::path::Path,
    folder: &std::path::Path,
    fingerprint: Option<String>,
) {
    copied_local_folders_registry().insert(copied_folder_key(project_dir, folder), fingerprint);
}

/// Forget the copies earlier installs of `project_dir` in this process
/// noted, as an install of it starts.
pub fn forget_copied_local_folders(project_dir: &std::path::Path) {
    let project = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
    copied_local_folders_registry().retain(|(noted_project, _), _| *noted_project != project);
}

fn collect_file_link_manifest_input_with(
    project_dir: &std::path::Path,
    pkg_content: &str,
    store_version: lpm_store::StoreVersion,
    fingerprints: CopyFingerprints,
    lock_root_peer_hint: LockRootPeerHint<'_>,
) -> FileLinkManifestInput {
    let mut buf: Vec<(std::path::PathBuf, Vec<u8>)> = Vec::new();
    if may_contain_local_source_specifier(pkg_content) {
        let mut visited: std::collections::HashSet<std::path::PathBuf> =
            std::collections::HashSet::new();
        walk_file_link_deps(project_dir, pkg_content, 0, 3, &mut visited, &mut buf);
    }

    let workspace_snapshot =
        crate::workspace_discovery_cache::workspace_freshness_snapshot(project_dir, || {
            collect_workspace_freshness_snapshot(project_dir)
        });

    let copies = if store_version.uses_virtual_store() {
        local_folder_copy_fingerprints(
            project_dir,
            pkg_content,
            &buf,
            &workspace_snapshot,
            fingerprints,
        )
    } else {
        Vec::new()
    };
    let discovered_workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten();
    let ws_graph = discovered_workspace.as_ref().map(workspace_freshness_graph);
    let ws_canon_root = ws_graph.as_deref().map(|g| g.canon_root.as_path());
    let overlay_entries = match (discovered_workspace.as_deref(), ws_graph.as_deref()) {
        (Some(ws), Some(graph)) => collect_importer_workspace_overlay_entries(
            ws,
            graph,
            project_dir,
            pkg_content,
            lock_root_peer_hint,
        ),
        _ => Vec::new(),
    };
    let overrides =
        build_manifest_overrides(buf, overlay_entries, &workspace_snapshot, ws_canon_root);
    let mut copies_suffix = Vec::new();
    if !copies.is_empty() {
        append_local_folder_copy_section(&mut copies_suffix, &copies, ws_canon_root);
    }
    FileLinkManifestInput {
        workspace_snapshot,
        overrides,
        copies_suffix,
    }
}

fn normalize_workspace_freshness_key(
    path: std::path::PathBuf,
    canon_root: Option<&std::path::Path>,
) -> std::path::PathBuf {
    if let Some(root) = canon_root
        && let Ok(rel) = path.strip_prefix(root)
    {
        return rel.to_path_buf();
    }
    path
}

fn build_manifest_overrides(
    buf: Vec<(std::path::PathBuf, Vec<u8>)>,
    mut overlay_entries: Vec<(std::path::PathBuf, std::sync::Arc<[u8]>)>,
    workspace_snapshot: &crate::workspace_discovery_cache::WorkspaceFreshnessSnapshot,
    ws_canon_root: Option<&std::path::Path>,
) -> Vec<(std::path::PathBuf, std::sync::Arc<[u8]>)> {
    if buf.is_empty() && overlay_entries.is_empty() {
        return Vec::new();
    }

    let ws_entries = &workspace_snapshot.entries;
    let mut local_entries: Vec<(std::path::PathBuf, std::sync::Arc<[u8]>)> =
        Vec::with_capacity(buf.len() + overlay_entries.len());
    local_entries.append(&mut overlay_entries);
    for (path, content) in buf {
        let key = normalize_workspace_freshness_key(path, ws_canon_root);
        if ws_entries
            .binary_search_by(|(ws_path, _)| ws_path.cmp(&key))
            .is_ok()
        {
            // Keep the workspace snapshot's (or upstream overlay's) member/root
            // view when a `link:` or `file:` spec points at a workspace member.
            continue;
        }
        let normalized =
            manifest_for_install_hash_with_role(&content, ManifestHashRole::LocalFolder)
                .into_owned();
        local_entries.push((key, std::sync::Arc::from(normalized)));
    }
    if local_entries.is_empty() {
        return Vec::new();
    }
    local_entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    local_entries.dedup_by(|left, right| left.0 == right.0);

    // Drop any entry whose normalized bytes already equal the shared snapshot.
    local_entries.retain(|(path, content)| {
        !ws_entries
            .binary_search_by(|(ws_path, _)| ws_path.cmp(path))
            .is_ok_and(|index| ws_entries[index].1.as_slice() == content.as_ref())
    });
    local_entries
}

/// What a store copy of a local folder holds, by folder: its
/// [`lpm_store::v2::local_source_fingerprint`], or `None` when the folder
/// can't be fingerprinted.
type LocalFolderCopyFingerprint = (std::path::PathBuf, Option<String>);

/// The folders the virtual-store install of `project_dir` copies, sorted,
/// each with the fingerprint of the files its copy holds: its
/// [`copied_local_folders`], and the folders of the workspace members it
/// copies (see [`crate::commands::install::member_copy_folders`]).
fn local_folder_copy_fingerprints(
    project_dir: &std::path::Path,
    pkg_content: &str,
    walked: &[(std::path::PathBuf, Vec<u8>)],
    workspace_snapshot: &crate::workspace_discovery_cache::WorkspaceFreshnessSnapshot,
    fingerprints: CopyFingerprints,
) -> Vec<LocalFolderCopyFingerprint> {
    let mut folders = copied_local_folders(project_dir, pkg_content, walked);
    if may_copy_workspace_members(pkg_content, workspace_snapshot) {
        let members = crate::commands::install::member_copy_folders(project_dir);
        if !members.sources.is_empty() {
            // A copied member's own `file:` folders are copies in this
            // project's graph too; its `link:` folders are linked.
            let mut frontier = Vec::new();
            for source in &members.sources {
                let manifest = lpm_common::read_file_capped(
                    &source.join("package.json"),
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                )
                .unwrap_or_default();
                if std::str::from_utf8(&manifest).is_ok_and(may_contain_local_source_specifier) {
                    frontier.extend(local_folder_dependencies(source, &manifest, false));
                }
            }
            folders.extend(copied_folders_from(project_dir, frontier, walked));
            folders.extend(members.sources.iter().cloned());
            folders.sort_unstable();
            folders.dedup();
        }
    }
    folders
        .into_iter()
        .map(|folder| {
            let copied = match fingerprints {
                CopyFingerprints::AsCopied => copied_local_folders_registry()
                    .get(&copied_folder_key(project_dir, &folder))
                    .cloned(),
                CopyFingerprints::Current => None,
            };
            let fingerprint =
                copied.unwrap_or_else(|| lpm_store::v2::local_source_fingerprint(&folder));
            (folder, fingerprint)
        })
        .collect()
}

/// The canonical `file:` folders the virtual-store install of
/// `project_dir`, whose manifest is `pkg_content`, links from store copies,
/// sorted: its own, then theirs, three levels deep as
/// [`walk_file_link_deps`] reads them, whose manifests `walked` holds. A
/// workspace project's folder is linked rather than copied, and its own
/// install holds the folders it names.
fn copied_local_folders(
    project_dir: &std::path::Path,
    pkg_content: &str,
    walked: &[(std::path::PathBuf, Vec<u8>)],
) -> Vec<std::path::PathBuf> {
    if walked.is_empty() {
        return Vec::new();
    }
    copied_folders_from(
        project_dir,
        local_folder_dependencies(project_dir, pkg_content.as_bytes(), true),
        walked,
    )
}

/// The canonical local folders in `frontier` that the install of
/// `project_dir` copies, and theirs, three levels deep, sorted. `walked`
/// holds manifests already read; any other is read from its folder. A
/// workspace project's folder is linked rather than copied, and its own
/// install holds the folders it names.
fn copied_folders_from(
    project_dir: &std::path::Path,
    mut frontier: Vec<std::path::PathBuf>,
    walked: &[(std::path::PathBuf, Vec<u8>)],
) -> Vec<std::path::PathBuf> {
    const MAX_DEPTH: usize = 3;
    if frontier.is_empty() {
        return Vec::new();
    }
    let manifests: std::collections::HashMap<&std::path::Path, &[u8]> = walked
        .iter()
        .map(|(folder, manifest)| (folder.as_path(), manifest.as_slice()))
        .collect();
    let workspace_projects = crate::commands::install::workspace_project_folders(project_dir);
    let mut copies = Vec::with_capacity(walked.len());
    let mut seen = std::collections::HashSet::with_capacity(walked.len());
    for depth in 0..MAX_DEPTH {
        let mut next = Vec::new();
        for folder in frontier {
            if workspace_projects.contains_key(&folder) || !seen.insert(folder.clone()) {
                continue;
            }
            if depth + 1 < MAX_DEPTH {
                let read;
                let manifest = match manifests.get(folder.as_path()) {
                    Some(manifest) => *manifest,
                    None => {
                        read = lpm_common::read_file_capped(
                            &folder.join("package.json"),
                            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                        )
                        .unwrap_or_default();
                        &read
                    }
                };
                // A local folder's own devDependencies are never installed.
                next.extend(local_folder_dependencies(&folder, manifest, false));
            }
            copies.push(folder);
        }
        frontier = next;
    }
    copies.sort_unstable();
    copies
}

/// The canonical folders `manifest`, the package.json of the project at
/// `base_dir`, names through `file:` specifiers, in its dependency maps
/// (`devDependencies` only with `include_dev`).
fn local_folder_dependencies(
    base_dir: &std::path::Path,
    manifest: &[u8],
    include_dev: bool,
) -> Vec<std::path::PathBuf> {
    let manifest = manifest.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(manifest);
    let Ok(serde_json::Value::Object(document)) = serde_json::from_slice(manifest) else {
        return Vec::new();
    };
    let mut folders = Vec::new();
    for field in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        if field == "devDependencies" && !include_dev {
            continue;
        }
        let Some(dependencies) = document.get(field).and_then(|value| value.as_object()) else {
            continue;
        };
        for spec in dependencies.values().filter_map(|spec| spec.as_str()) {
            // A `link:` folder is linked itself: its files never make an
            // install stale, and nothing in it is copied.
            let Some(path) = lpm_resolver::specifier::local_file_specifier_path(spec) else {
                continue;
            };
            let folder = base_dir.join(path);
            if folder.is_dir()
                && let Ok(folder) = crate::workspace_discovery_cache::canonicalize_cached(&folder)
            {
                folders.push(folder);
            }
        }
    }
    folders
}

/// Whether the project whose manifest is `pkg_content`, in the workspace
/// `workspace_snapshot` describes, may copy a workspace member: its manifest
/// marks a dependency `injected`, or the workspace root's `package.json` or
/// `pnpm-workspace.yaml` sets `injectWorkspacePackages`. Never false when it
/// does; an escape sequence that could spell either counts as a mention.
fn may_copy_workspace_members(
    pkg_content: &str,
    workspace_snapshot: &crate::workspace_discovery_cache::WorkspaceFreshnessSnapshot,
) -> bool {
    if workspace_snapshot.entries.is_empty() {
        return false;
    }
    if pkg_content.contains("\"injected\"") || pkg_content.contains("\\u") {
        return true;
    }
    // The snapshot keys the root's files by their own paths and every member
    // by its folder. Its package.json entry is re-serialized JSON, which
    // spells every key out; YAML may escape one.
    workspace_snapshot.entries.iter().any(|(path, content)| {
        match path.file_name().and_then(|name| name.to_str()) {
            Some("package.json") => {
                memchr::memmem::find(content, b"injectWorkspacePackages").is_some()
            }
            Some("pnpm-workspace.yaml") => {
                memchr::memmem::find(content, b"injectWorkspacePackages").is_some()
                    || memchr::memchr(b'\\', content).is_some()
            }
            _ => false,
        }
    })
}

/// Appends `copies` to the freshness bytes. A folder without a fingerprint
/// gets a value no other computation repeats, so an install that copies it
/// never counts as up to date.
fn append_local_folder_copy_section(
    out: &mut Vec<u8>,
    copies: &[LocalFolderCopyFingerprint],
    ws_canon_root: Option<&std::path::Path>,
) {
    out.extend_from_slice(b"\0lpm-local-folder-copies-v1\0");
    let mut normalized: Vec<(std::path::PathBuf, Option<&str>)> = copies
        .iter()
        .map(|(folder, fingerprint)| {
            (
                normalize_workspace_freshness_key(folder.clone(), ws_canon_root),
                fingerprint.as_deref(),
            )
        })
        .collect();
    normalized.sort_by(|a, b| a.0.cmp(&b.0));
    for (key, fingerprint) in normalized {
        out.extend_from_slice(key.as_os_str().as_encoded_bytes());
        out.push(0);
        match fingerprint {
            Some(fingerprint) => out.extend_from_slice(fingerprint.as_bytes()),
            None => out.extend_from_slice(unrepeatable_fingerprint().as_bytes()),
        }
        out.push(0);
    }
}

fn unrepeatable_fingerprint() -> String {
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!(
        "unknown-{}-{nanos}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

#[inline]
fn append_manifest_wire_entry(out: &mut Vec<u8>, path: &std::path::Path, normalized: &[u8]) {
    out.extend_from_slice(path.to_string_lossy().as_bytes());
    out.push(0);
    out.extend_from_slice(normalized);
    out.push(0);
}

#[inline]
fn feed_manifest_wire_entry(hasher: &mut Sha256, path: &std::path::Path, normalized: &[u8]) {
    hasher.update(path.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    hasher.update(normalized);
    hasher.update(b"\0");
}

pub fn collect_file_link_manifest_bytes(
    project_dir: &std::path::Path,
    pkg_content: &str,
    store_version: lpm_store::StoreVersion,
) -> Vec<u8> {
    collect_file_link_manifest_bytes_shared(project_dir, pkg_content, store_version).into_vec()
}

fn collect_workspace_freshness_snapshot(
    project_dir: &std::path::Path,
) -> crate::workspace_discovery_cache::WorkspaceFreshnessSnapshot {
    let mut freshness_files = std::collections::HashSet::new();
    let mut visited = std::collections::HashSet::new();
    let mut normalized_entries = Vec::new();
    let mut raw_local_deps = Vec::new();

    let Ok(Some(workspace)) = crate::workspace_discovery_cache::discover_workspace(project_dir)
    else {
        if let Some(path) = nearest_pnpm_workspace_yaml(project_dir) {
            push_freshness_file(
                path,
                None,
                ManifestHashRole::LocalFolder,
                &mut freshness_files,
                &mut normalized_entries,
            );
        }
        return crate::workspace_discovery_cache::WorkspaceFreshnessSnapshot::from_normalized_entries(
            normalized_entries,
        );
    };
    let graph = workspace_freshness_graph(&workspace);
    let canon_root = &graph.canon_root;
    let keep_root_deps = graph.keep_root_deps;

    if let Some(path) = nearest_pnpm_workspace_yaml(project_dir) {
        push_freshness_file(
            path,
            Some(canon_root),
            ManifestHashRole::LocalFolder,
            &mut freshness_files,
            &mut normalized_entries,
        );
    }
    push_freshness_file(
        workspace.root.join("pnpm-workspace.yaml"),
        Some(canon_root),
        ManifestHashRole::LocalFolder,
        &mut freshness_files,
        &mut normalized_entries,
    );
    push_freshness_file(
        workspace.root.join(".yarnrc.yml"),
        Some(canon_root),
        ManifestHashRole::LocalFolder,
        &mut freshness_files,
        &mut normalized_entries,
    );
    let root_keep_version = graph.node_keep_version[WORKSPACE_ROOT_NODE];
    push_freshness_file(
        workspace.root.join("package.json"),
        Some(canon_root),
        ManifestHashRole::WorkspaceRoot {
            keep_root_deps,
            keep_version: root_keep_version,
        },
        &mut freshness_files,
        &mut normalized_entries,
    );

    // Pre-mark canonical workspace member paths so `walk_file_link_deps` never
    // captures a workspace member under `ManifestHashRole::LocalFolder` before
    // the member loop normalizes it with `ManifestHashRole::WorkspaceMember`.
    let mut member_realpaths: Vec<(std::path::PathBuf, bool)> =
        Vec::with_capacity(workspace.members.len());
    for (idx, member) in workspace.members.iter().enumerate() {
        let Ok(realpath) = crate::workspace_discovery_cache::canonicalize_cached(&member.path)
        else {
            continue;
        };
        if !visited.insert(realpath.clone()) {
            continue;
        }
        let keep_version = graph.node_keep_version[idx + 1];
        member_realpaths.push((realpath, keep_version));
    }

    normalized_entries.reserve(member_realpaths.len());
    for (realpath, keep_version) in member_realpaths {
        let Ok(member_content) = lpm_common::read_text_file_capped(
            &realpath.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) else {
            continue;
        };
        let normalized = manifest_for_install_hash_with_role(
            member_content.as_bytes(),
            ManifestHashRole::WorkspaceMember { keep_version },
        )
        .into_owned();
        let entry_key = normalize_workspace_freshness_key(realpath.clone(), Some(canon_root));
        normalized_entries.push((entry_key, normalized));
        if may_contain_local_source_specifier(&member_content) {
            walk_file_link_deps(
                &realpath,
                &member_content,
                0,
                3,
                &mut visited,
                &mut raw_local_deps,
            );
        }
    }
    for (path, raw_content) in raw_local_deps {
        let normalized =
            manifest_for_install_hash_with_role(&raw_content, ManifestHashRole::LocalFolder)
                .into_owned();
        let entry_key = normalize_workspace_freshness_key(path, Some(canon_root));
        normalized_entries.push((entry_key, normalized));
    }
    crate::workspace_discovery_cache::WorkspaceFreshnessSnapshot::from_normalized_entries(
        normalized_entries,
    )
}

fn map_has_dollar_override_ref(map: &std::collections::HashMap<String, String>) -> bool {
    map.values().any(|raw| {
        let trimmed = raw.trim();
        trimmed.starts_with('$') && trimmed.len() > 1 && !trimmed.starts_with("$$")
    })
}

fn package_has_dollar_override_ref(pkg: &lpm_workspace::PackageJson) -> bool {
    map_has_dollar_override_ref(&pkg.overrides)
        || map_has_dollar_override_ref(&pkg.resolutions)
        || pkg
            .lpm
            .as_ref()
            .is_some_and(|lpm| map_has_dollar_override_ref(&lpm.overrides))
        || map_has_dollar_override_ref(pkg.pnpm_overrides_map())
}

fn workspace_has_dollar_override_ref(workspace: &lpm_workspace::Workspace) -> bool {
    package_has_dollar_override_ref(&workspace.root_package)
        || workspace
            .members
            .iter()
            .any(|member| package_has_dollar_override_ref(&member.package))
}

fn parse_workspace_protocol_target<'a>(ws_spec: &'a str, dep_name: &'a str) -> (&'a str, &'a str) {
    let ws_spec = ws_spec.trim();
    if let Some(after_at) = ws_spec.strip_prefix('@')
        && let Some(slash) = after_at.find('/')
        && let Some(at_rel) = after_at[slash + 1..].find('@')
    {
        let split_at = 1 + slash + 1 + at_rel;
        return (&ws_spec[..split_at], ws_spec[split_at + 1..].trim());
    }
    if !ws_spec.starts_with('@')
        && let Some(at_pos) = ws_spec.find('@')
    {
        let candidate_name = ws_spec[..at_pos].trim();
        if !candidate_name.is_empty()
            && !candidate_name.starts_with('.')
            && !candidate_name.starts_with('/')
        {
            return (candidate_name, ws_spec[at_pos + 1..].trim());
        }
    }
    (dep_name, ws_spec)
}

fn resolve_catalog_spec<'a>(
    raw_spec: &'a str,
    dep_name: &str,
    catalogs: &'a std::collections::HashMap<String, std::collections::HashMap<String, String>>,
) -> Option<&'a str> {
    lpm_workspace::resolve_catalog_reference(dep_name, raw_spec.trim(), catalogs)
        .ok()
        .flatten()
}

fn spec_is_version_sensitive_for_member(
    raw_spec: &str,
    member_names: &std::collections::HashSet<&str>,
    catalogs: &std::collections::HashMap<String, std::collections::HashMap<String, String>>,
    dep_name: &str,
    depth: u8,
) -> Option<String> {
    if depth > 4 {
        return None;
    }
    let trimmed = raw_spec.trim();
    if let Some(resolved) = resolve_catalog_spec(trimmed, dep_name, catalogs) {
        return spec_is_version_sensitive_for_member(
            resolved,
            member_names,
            catalogs,
            dep_name,
            depth + 1,
        );
    }
    let (target_name, inner_spec) = if let Some(rest) = trimmed.strip_prefix("npm:") {
        let split_at = if let Some(after_at) = rest.strip_prefix('@') {
            let slash = after_at.find('/')?;
            let after_name = &after_at[slash + 1..];
            after_name.find('@').map(|pos| 1 + slash + 1 + pos)
        } else {
            rest.find('@')
        };
        match split_at {
            Some(pos) => (&rest[..pos], rest[pos + 1..].trim()),
            None => (rest, "*"),
        }
    } else if let Some(ws_rest) = trimmed.strip_prefix("workspace:") {
        let (ws_target, ws_range) = parse_workspace_protocol_target(ws_rest, dep_name);
        if !member_names.contains(ws_target) {
            return None;
        }
        if matches!(ws_range, "*" | "^" | "~")
            || ws_range.starts_with('.')
            || ws_range.starts_with('/')
        {
            return None;
        }
        return Some(ws_target.to_string());
    } else {
        (dep_name, trimmed)
    };
    if !member_names.contains(target_name) {
        return None;
    }
    if let Some(ws_rest) = inner_spec.strip_prefix("workspace:") {
        let (ws_target, ws_range) = parse_workspace_protocol_target(ws_rest, target_name);
        if !member_names.contains(ws_target) {
            return None;
        }
        if matches!(ws_range, "*" | "^" | "~")
            || ws_range.starts_with('.')
            || ws_range.starts_with('/')
        {
            return None;
        }
        return Some(ws_target.to_string());
    }
    if inner_spec.starts_with("link:")
        || inner_spec.starts_with("file:")
        || inner_spec.starts_with("git+")
        || inner_spec.starts_with("git:")
        || inner_spec.starts_with("http://")
        || inner_spec.starts_with("https://")
        || inner_spec.starts_with("catalog:")
        || inner_spec.starts_with("jsr:")
    {
        return None;
    }
    Some(target_name.to_string())
}

fn version_sensitive_workspace_members(
    workspace: &lpm_workspace::Workspace,
) -> std::collections::HashSet<String> {
    let mut member_names: std::collections::HashSet<&str> = workspace
        .members
        .iter()
        .filter_map(|m| m.package.name.as_deref())
        .collect();
    if let Some(root_name) = workspace.root_package.name.as_deref() {
        member_names.insert(root_name);
    }
    let mut sensitive = std::collections::HashSet::new();
    for pkg in
        std::iter::once(&workspace.root_package).chain(workspace.members.iter().map(|m| &m.package))
    {
        for map in [
            &pkg.dependencies,
            &pkg.dev_dependencies,
            &pkg.optional_dependencies,
            &pkg.peer_dependencies,
        ] {
            for (dep_name, raw_spec) in map {
                if let Some(member) = spec_is_version_sensitive_for_member(
                    raw_spec,
                    &member_names,
                    &workspace.root_package.catalogs,
                    dep_name,
                    0,
                ) {
                    sensitive.insert(member);
                }
            }
        }
    }
    sensitive
}

const WORKSPACE_ROOT_NODE: usize = 0;

/// Workspace-wide freshness invariants memoized once per `Arc<Workspace>`
/// inside `WorkspaceFreshnessCache`, preventing O(N²) canonicalizations,
/// manifest reads, and graph scans on large monorepos.
///
/// Node `0` represents the workspace root; nodes `1..=members.len()` represent
/// workspace members.
struct WorkspaceFreshnessGraph {
    canon_root: std::path::PathBuf,
    keep_root_deps: bool,
    node_by_name: std::collections::HashMap<String, usize>,
    node_by_canon_dir: std::collections::HashMap<std::path::PathBuf, usize>,
    node_versions: Vec<Option<lpm_resolver::NpmVersion>>,
    node_has_peer_deps: Vec<bool>,
    node_paths: Vec<std::path::PathBuf>,
    node_entry_keys: Vec<std::path::PathBuf>,
    node_keep_version: Vec<bool>,
    upstream_runtime_edges: Vec<Vec<usize>>,
    upstream_dev_edges: Vec<Vec<usize>>,
    node_overlay_bytes: Vec<std::sync::OnceLock<Option<std::sync::Arc<[u8]>>>>,
}

impl WorkspaceFreshnessGraph {
    fn build(workspace: &lpm_workspace::Workspace) -> Self {
        let canon_root =
            crate::workspace_discovery_cache::canonicalize_or_original(&workspace.root);
        let keep_root_deps = workspace_has_dollar_override_ref(workspace);
        let version_sensitive_members = version_sensitive_workspace_members(workspace);

        let node_count = workspace.members.len() + 1;
        let mut node_by_name: std::collections::HashMap<String, usize> =
            std::collections::HashMap::with_capacity(node_count);
        let mut node_by_canon_dir: std::collections::HashMap<std::path::PathBuf, usize> =
            std::collections::HashMap::with_capacity(node_count);
        let mut node_versions = Vec::with_capacity(node_count);
        let mut node_has_peer_deps = Vec::with_capacity(node_count);
        let mut node_paths = Vec::with_capacity(node_count);
        let mut node_entry_keys = Vec::with_capacity(node_count);
        let mut node_keep_version = Vec::with_capacity(node_count);
        let mut node_overlay_bytes = Vec::with_capacity(node_count);

        // Node 0: workspace root.
        node_by_canon_dir.insert(canon_root.clone(), WORKSPACE_ROOT_NODE);
        node_versions
            .push(lpm_resolver::NpmVersion::parse(workspace.root_package.workspace_version()).ok());
        node_has_peer_deps.push(!workspace.root_package.peer_dependencies.is_empty());
        node_paths.push(workspace.root.clone());
        let root_manifest_canon = crate::workspace_discovery_cache::canonicalize_or_original(
            &workspace.root.join("package.json"),
        );
        node_entry_keys.push(normalize_workspace_freshness_key(
            root_manifest_canon,
            Some(&canon_root),
        ));
        node_keep_version.push(
            workspace
                .root_package
                .name
                .as_deref()
                .is_some_and(|name| version_sensitive_members.contains(name)),
        );
        node_overlay_bytes.push(std::sync::OnceLock::new());

        // Nodes 1..=members.len(): workspace members.
        for (idx, member) in workspace.members.iter().enumerate() {
            let node_idx = idx + 1;
            if let Some(name) = member.package.name.as_deref() {
                node_by_name.insert(name.to_string(), node_idx);
            }
            let canon = crate::workspace_discovery_cache::canonicalize_or_original(&member.path);
            node_by_canon_dir.insert(canon.clone(), node_idx);
            node_versions
                .push(lpm_resolver::NpmVersion::parse(member.package.workspace_version()).ok());
            node_has_peer_deps.push(!member.package.peer_dependencies.is_empty());
            node_paths.push(member.path.clone());
            node_entry_keys.push(normalize_workspace_freshness_key(canon, Some(&canon_root)));
            node_keep_version.push(
                member
                    .package
                    .name
                    .as_deref()
                    .is_some_and(|name| version_sensitive_members.contains(name)),
            );
            node_overlay_bytes.push(std::sync::OnceLock::new());
        }
        // Insert named workspace root if not shadowed by a member name.
        if let Some(root_name) = workspace.root_package.name.as_deref() {
            node_by_name
                .entry(root_name.to_string())
                .or_insert(WORKSPACE_ROOT_NODE);
        }

        let mut upstream_runtime_edges = Vec::with_capacity(node_count);
        let mut upstream_dev_edges = Vec::with_capacity(node_count);

        for node_idx in 0..node_count {
            let (dir, pkg) = if node_idx == WORKSPACE_ROOT_NODE {
                (workspace.root.as_path(), &workspace.root_package)
            } else {
                let member = &workspace.members[node_idx - 1];
                (member.path.as_path(), &member.package)
            };
            let mut runtime_edges = Vec::new();
            for map in [
                &pkg.dependencies,
                &pkg.optional_dependencies,
                &pkg.peer_dependencies,
            ] {
                for (dep_name, raw_spec) in map {
                    if let Some(target) = resolve_workspace_node_target(
                        dir,
                        dep_name,
                        raw_spec,
                        &workspace.root_package.catalogs,
                        &node_by_name,
                        &node_by_canon_dir,
                        &node_versions,
                        0,
                    ) && target != node_idx
                        && !runtime_edges.contains(&target)
                    {
                        runtime_edges.push(target);
                    }
                }
            }
            let mut dev_edges = Vec::new();
            for (dep_name, raw_spec) in &pkg.dev_dependencies {
                if let Some(target) = resolve_workspace_node_target(
                    dir,
                    dep_name,
                    raw_spec,
                    &workspace.root_package.catalogs,
                    &node_by_name,
                    &node_by_canon_dir,
                    &node_versions,
                    0,
                ) && target != node_idx
                    && !runtime_edges.contains(&target)
                    && !dev_edges.contains(&target)
                {
                    dev_edges.push(target);
                }
            }
            upstream_runtime_edges.push(runtime_edges);
            upstream_dev_edges.push(dev_edges);
        }

        Self {
            canon_root,
            keep_root_deps,
            node_by_name,
            node_by_canon_dir,
            node_versions,
            node_has_peer_deps,
            node_paths,
            node_entry_keys,
            node_keep_version,
            upstream_runtime_edges,
            upstream_dev_edges,
            node_overlay_bytes,
        }
    }

    fn overlay_bytes_for_node(&self, node_idx: usize) -> Option<std::sync::Arc<[u8]>> {
        self.node_overlay_bytes[node_idx]
            .get_or_init(|| {
                let manifest_path = self.node_paths[node_idx].join("package.json");
                let raw = lpm_common::read_file_capped(
                    &manifest_path,
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                )
                .ok()?;
                let keep_version = self.node_keep_version[node_idx];
                let role = if node_idx == WORKSPACE_ROOT_NODE {
                    ManifestHashRole::WorkspaceRoot {
                        keep_root_deps: true,
                        keep_version,
                    }
                } else {
                    ManifestHashRole::UpstreamWorkspaceMember { keep_version }
                };
                let normalized = manifest_for_install_hash_with_role(&raw, role).into_owned();
                Some(std::sync::Arc::from(normalized))
            })
            .clone()
    }

    fn upstream_nodes_for(
        &self,
        workspace: &lpm_workspace::Workspace,
        project_dir: &std::path::Path,
        project_pkg_override: Option<&lpm_workspace::PackageJson>,
    ) -> Vec<usize> {
        let project_canon = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
        let self_node = self.node_by_canon_dir.get(&project_canon).copied();

        let mut visited = std::collections::HashSet::new();
        if let Some(self_idx) = self_node {
            visited.insert(self_idx);
        }
        let mut queue = std::collections::VecDeque::new();
        let mut reached = Vec::new();

        if let Some(pkg) = project_pkg_override {
            for map in [
                &pkg.dependencies,
                &pkg.dev_dependencies,
                &pkg.optional_dependencies,
                &pkg.peer_dependencies,
            ] {
                for (dep_name, raw_spec) in map {
                    if let Some(idx) = resolve_workspace_node_target(
                        project_dir,
                        dep_name,
                        raw_spec,
                        &workspace.root_package.catalogs,
                        &self.node_by_name,
                        &self.node_by_canon_dir,
                        &self.node_versions,
                        0,
                    ) && visited.insert(idx)
                    {
                        reached.push(idx);
                        queue.push_back(idx);
                    }
                }
            }
        } else if let Some(self_idx) = self_node {
            for &idx in self.upstream_runtime_edges[self_idx]
                .iter()
                .chain(&self.upstream_dev_edges[self_idx])
            {
                if visited.insert(idx) {
                    reached.push(idx);
                    queue.push_back(idx);
                }
            }
        } else {
            return Vec::new();
        }

        while let Some(current_idx) = queue.pop_front() {
            for &next_idx in &self.upstream_runtime_edges[current_idx] {
                if visited.insert(next_idx) {
                    reached.push(next_idx);
                    queue.push_back(next_idx);
                }
            }
        }

        reached
    }
}

fn workspace_freshness_graph(
    workspace: &std::sync::Arc<lpm_workspace::Workspace>,
) -> std::sync::Arc<WorkspaceFreshnessGraph> {
    crate::workspace_discovery_cache::memoized(workspace, || {
        Ok::<WorkspaceFreshnessGraph, std::convert::Infallible>(WorkspaceFreshnessGraph::build(
            workspace,
        ))
    })
    .unwrap_or_else(|e| match e {})
}

fn range_matches_workspace_node(
    raw_range: &str,
    node_idx: usize,
    node_versions: &[Option<lpm_resolver::NpmVersion>],
) -> bool {
    let Some(version) = node_versions.get(node_idx).and_then(Option::as_ref) else {
        return false;
    };
    crate::commands::install::version_satisfies_parsed(version, raw_range)
}

#[allow(clippy::too_many_arguments)]
fn resolve_workspace_node_target(
    from_dir: &std::path::Path,
    dep_name: &str,
    raw_spec: &str,
    catalogs: &std::collections::HashMap<String, std::collections::HashMap<String, String>>,
    node_by_name: &std::collections::HashMap<String, usize>,
    node_by_canon_dir: &std::collections::HashMap<std::path::PathBuf, usize>,
    node_versions: &[Option<lpm_resolver::NpmVersion>],
    depth: u8,
) -> Option<usize> {
    if depth > 4 {
        return None;
    }
    let trimmed = raw_spec.trim();
    if let Some(resolved) = resolve_catalog_spec(trimmed, dep_name, catalogs) {
        return resolve_workspace_node_target(
            from_dir,
            dep_name,
            resolved,
            catalogs,
            node_by_name,
            node_by_canon_dir,
            node_versions,
            depth + 1,
        );
    }
    if let Some(local_rel) = lpm_resolver::specifier::local_file_specifier_path(trimmed)
        .or_else(|| trimmed.strip_prefix("link:"))
    {
        let target = from_dir.join(local_rel);
        let canon = crate::workspace_discovery_cache::canonicalize_or_original(&target);
        return node_by_canon_dir.get(&canon).copied();
    }
    if let Some(ws_rest) = trimmed.strip_prefix("workspace:") {
        let (ws_target, ws_range) = parse_workspace_protocol_target(ws_rest, dep_name);
        if ws_range.starts_with('.') || ws_range.starts_with('/') {
            let target = from_dir.join(ws_range);
            let canon = crate::workspace_discovery_cache::canonicalize_or_original(&target);
            if let Some(&idx) = node_by_canon_dir.get(&canon) {
                return Some(idx);
            }
        }
        return node_by_name.get(ws_target).copied();
    }
    if let Some(rest) = trimmed.strip_prefix("npm:") {
        let split_at = if let Some(after_at) = rest.strip_prefix('@') {
            let slash = after_at.find('/')?;
            let after_name = &after_at[slash + 1..];
            after_name.find('@').map(|pos| 1 + slash + 1 + pos)
        } else {
            rest.find('@')
        };
        let (target_name, inner_spec) = match split_at {
            Some(pos) => (&rest[..pos], rest[pos + 1..].trim()),
            None => (rest, "*"),
        };
        if let Some(ws_rest) = inner_spec.strip_prefix("workspace:") {
            let (ws_target, _) = parse_workspace_protocol_target(ws_rest, target_name);
            return node_by_name.get(ws_target).copied();
        }
        let &idx = node_by_name.get(target_name)?;
        return range_matches_workspace_node(inner_spec, idx, node_versions).then_some(idx);
    }
    if trimmed.starts_with("git+")
        || trimmed.starts_with("git:")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("jsr:")
    {
        return None;
    }
    let &idx = node_by_name.get(dep_name)?;
    range_matches_workspace_node(trimmed, idx, node_versions).then_some(idx)
}

/// Workspace member (and named workspace root, when depended on) directories
/// that `project_dir` transitively depends on (excluding `project_dir` itself).
pub fn upstream_workspace_member_dirs(
    workspace: &std::sync::Arc<lpm_workspace::Workspace>,
    project_dir: &std::path::Path,
) -> Vec<std::path::PathBuf> {
    let graph = workspace_freshness_graph(workspace);
    graph
        .upstream_nodes_for(workspace, project_dir, None)
        .into_iter()
        .map(|idx| graph.node_paths[idx].clone())
        .collect()
}

fn importer_uses_root_peer_providers(
    graph: &WorkspaceFreshnessGraph,
    project_dir: &std::path::Path,
    project_pkg: Option<&lpm_workspace::PackageJson>,
    upstream_nodes: &[usize],
    lock_root_peer_hint: LockRootPeerHint<'_>,
) -> bool {
    let project_canon = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
    if project_canon == graph.canon_root {
        return false;
    }
    if project_pkg.is_some_and(|pkg| !pkg.peer_dependencies.is_empty()) {
        return true;
    }
    if upstream_nodes
        .iter()
        .any(|&idx| graph.node_has_peer_deps[idx])
    {
        return true;
    }
    lock_root_peer_hint.uses_root_peer_providers() == Some(true)
}

fn collect_importer_workspace_overlay_entries(
    workspace: &lpm_workspace::Workspace,
    graph: &WorkspaceFreshnessGraph,
    project_dir: &std::path::Path,
    pkg_content: &str,
    lock_root_peer_hint: LockRootPeerHint<'_>,
) -> Vec<(std::path::PathBuf, std::sync::Arc<[u8]>)> {
    let parsed_pkg: Option<lpm_workspace::PackageJson> =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(pkg_content)).ok();
    let upstream_nodes = graph.upstream_nodes_for(workspace, project_dir, parsed_pkg.as_ref());
    let needs_root_peer_overlay = !graph.keep_root_deps
        && !upstream_nodes.contains(&WORKSPACE_ROOT_NODE)
        && importer_uses_root_peer_providers(
            graph,
            project_dir,
            parsed_pkg.as_ref(),
            &upstream_nodes,
            lock_root_peer_hint,
        );

    if upstream_nodes.is_empty() && !needs_root_peer_overlay {
        return Vec::new();
    }

    let mut overlays =
        Vec::with_capacity(upstream_nodes.len() + usize::from(needs_root_peer_overlay));
    for node_idx in upstream_nodes {
        if node_idx == WORKSPACE_ROOT_NODE && graph.keep_root_deps {
            continue;
        }
        if let Some(bytes) = graph.overlay_bytes_for_node(node_idx) {
            overlays.push((graph.node_entry_keys[node_idx].clone(), bytes));
        }
    }
    if needs_root_peer_overlay
        && let Some(bytes) = graph.overlay_bytes_for_node(WORKSPACE_ROOT_NODE)
    {
        overlays.push((graph.node_entry_keys[WORKSPACE_ROOT_NODE].clone(), bytes));
    }

    overlays
}

fn nearest_pnpm_workspace_yaml(project_dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut current = Some(project_dir);
    while let Some(dir) = current {
        let candidate = dir.join("pnpm-workspace.yaml");
        if candidate.exists() {
            return Some(candidate);
        }
        current = dir.parent();
    }
    None
}

pub fn has_pnpm_workspace_yaml(project_dir: &std::path::Path) -> bool {
    nearest_pnpm_workspace_yaml(project_dir).is_some()
}

fn has_ancestor_workspace_yaml_or_yarnrc_uncached(
    start_dir: &std::path::Path,
    stop_before: Option<&std::path::Path>,
) -> bool {
    let mut current = Some(start_dir);
    while let Some(dir) = current {
        if stop_before.is_some_and(|stop| dir == stop) {
            break;
        }
        if dir.join("pnpm-workspace.yaml").symlink_metadata().is_ok() {
            return true;
        }
        // Only treat `.yarnrc.yml` as workspace-relevant when paired with a `package.json`
        // AND it defines catalogs (or cannot be parsed), so a standalone `.yarnrc.yml`
        // without catalogs keeps the mtime fast path.
        if dir.join(".yarnrc.yml").symlink_metadata().is_ok()
            && dir.join("package.json").symlink_metadata().is_ok()
            && lpm_workspace::yarnrc_defines_catalogs(dir).unwrap_or(true)
        {
            return true;
        }
        current = dir.parent();
    }
    false
}

struct AncestorWorkspaceYamlOrYarnrc(bool);

fn has_ancestor_workspace_yaml_or_yarnrc(project_dir: &std::path::Path) -> bool {
    if let Some(ws) = crate::workspace_discovery_cache::active_workspace(project_dir) {
        let root_has = crate::workspace_discovery_cache::memoized(&ws, || {
            Ok::<_, std::convert::Infallible>(AncestorWorkspaceYamlOrYarnrc(
                has_ancestor_workspace_yaml_or_yarnrc_uncached(&ws.root, None),
            ))
        })
        .is_ok_and(|val| val.0);
        if root_has || project_dir == ws.root {
            return root_has;
        }
        return has_ancestor_workspace_yaml_or_yarnrc_uncached(project_dir, Some(&ws.root));
    }
    has_ancestor_workspace_yaml_or_yarnrc_uncached(project_dir, None)
}

/// Whether the nearest `pnpm-workspace.yaml` declares workspace
/// `packages`. pnpm also accepts the file holding only settings
/// (`allowBuilds`, catalogs, overrides), which declares no workspace. A
/// file that can't be read or parsed counts as declaring packages, so
/// workspace discovery reports the problem.
pub fn pnpm_workspace_declares_packages(project_dir: &std::path::Path) -> bool {
    let Some(path) = nearest_pnpm_workspace_yaml(project_dir) else {
        return false;
    };
    let Ok(content) =
        lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return true;
    };
    match serde_yaml::from_str::<serde_yaml::Value>(lpm_common::strip_utf8_bom_str(&content)) {
        Ok(serde_yaml::Value::Null) => false,
        Ok(document) => document
            .get("packages")
            .is_some_and(|packages| packages.as_sequence().is_none_or(|list| !list.is_empty())),
        Err(_) => true,
    }
}

fn push_freshness_file(
    path: std::path::PathBuf,
    canon_root: Option<&std::path::Path>,
    role: ManifestHashRole,
    seen: &mut std::collections::HashSet<std::path::PathBuf>,
    buf: &mut Vec<(std::path::PathBuf, Vec<u8>)>,
) {
    let Ok((content, _)) = lpm_common::read_regular_file_capped_with_metadata(
        &path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) else {
        return;
    };
    let canon = crate::workspace_discovery_cache::canonicalize_or_original(&path);
    let key = normalize_workspace_freshness_key(canon, canon_root);
    if seen.insert(key.clone()) {
        buf.push((
            key,
            manifest_for_install_hash_with_role(&content, role).into_owned(),
        ));
    }
}

fn walk_file_link_deps(
    base_dir: &std::path::Path,
    pkg_content: &str,
    depth: u32,
    max_depth: u32,
    visited: &mut std::collections::HashSet<std::path::PathBuf>,
    buf: &mut Vec<(std::path::PathBuf, Vec<u8>)>,
) {
    if depth >= max_depth {
        return;
    }
    let Ok(pkg) =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(pkg_content))
    else {
        return;
    };
    for field in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        let Some(deps) = pkg.get(field).and_then(|v| v.as_object()) else {
            continue;
        };
        for (_name, raw) in deps {
            let Some(raw_str) = raw.as_str() else {
                continue;
            };
            let path_str =
                if let Some(p) = lpm_resolver::specifier::local_file_specifier_path(raw_str) {
                    p
                } else if let Some(p) = raw_str.strip_prefix("link:") {
                    p
                } else if let Some(p) = lpm_workspace::workspace_relative_path(raw_str) {
                    p
                } else {
                    continue;
                };
            let abs = base_dir.join(path_str);
            // Only directory sources participate in F7a. file: tarballs
            // are content-integrity-locked elsewhere; their bytes don't
            // drift between installs without a corresponding lockfile
            // entry rewrite.
            let Ok(meta) = std::fs::metadata(&abs) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            let Ok(realpath) = crate::workspace_discovery_cache::canonicalize_cached(&abs) else {
                continue;
            };
            if !visited.insert(realpath.clone()) {
                continue; // realpath cycle — skip
            }
            let Ok(manifest_content) = lpm_common::read_text_file_capped(
                &realpath.join("package.json"),
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            ) else {
                continue;
            };
            buf.push((realpath.clone(), manifest_content.as_bytes().to_vec()));
            // Recurse into this dep's own file/link deps. The recursive
            // base_dir is the source's realpath, NOT the consumer's
            // project_dir — relative paths in the source's package.json
            // resolve against the source's directory.
            walk_file_link_deps(
                &realpath,
                &manifest_content,
                depth + 1,
                max_depth,
                visited,
                buf,
            );
        }
    }
}

/// Full up-to-date predicate with the strongest semantics:
///
/// 1. All four artifacts must exist: package.json, lpm.lock, node_modules, .lpm/install-hash
/// 2. Hash of (package.json + lpm.lock) must match cached hash
/// 3. node_modules mtime must be ≤ install-hash mtime (detects external modifications)
///
/// Returns `InstallState` with the computed hash for downstream reuse.
///
/// fast path: when the install-hash file contains an optional
/// mtime line (written by [`write_install_hash`]) and the recorded
/// mtimes of package.json + lpm.lock still match, skips the hash
/// recomputation entirely — saving one file read of each manifest plus
/// the SHA-256 pass. On any mismatch (or absent mtime line) falls
/// through to the full-read path.
pub fn check_install_state(project_dir: &Path) -> InstallState {
    let pkg_json = project_dir.join("package.json");
    if !pkg_json.exists() {
        return InstallState {
            up_to_date: false,
            hash: None,
        };
    }

    // Read package.json + resolve linker BEFORE any freshness comparison.
    // pkg-read failure → no readable manifest, return hash=None.
    let Ok(pkg_content) =
        lpm_common::read_text_file_capped(&pkg_json, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return InstallState {
            up_to_date: false,
            hash: None,
        };
    };

    check_install_state_with_content(project_dir, &pkg_content)
}

/// Same semantics as [`check_install_state`] but accepts a pre-read
/// `package.json` content from the caller. Linker resolution still runs
/// internally with `cli_override = None`.
pub fn check_install_state_with_content(project_dir: &Path, pkg_content: &str) -> InstallState {
    if crate::test_overrides_enabled() {
        let cfg = lpm_cli_config::GlobalConfig::empty();
        return check_install_state_with_content_and_config(project_dir, pkg_content, &cfg);
    }
    match lpm_cli_config::GlobalConfig::load_checked() {
        Ok(cfg) => check_install_state_with_content_and_config(project_dir, pkg_content, &cfg),
        Err(_) => invalid_linker_state(project_dir, pkg_content),
    }
}

/// Compute the standard v10 install fingerprint for a project (covering
/// `package.json`, lockfile, local `file:`/`link:` and workspace freshness
/// snapshots, linker, integrity, platform, and install-time source analysis).
pub fn compute_project_install_fingerprint(
    project_dir: &Path,
    pkg_content: &str,
    lock_content: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    security_analysis_policy: SecurityAnalysisPolicy,
    store_version: lpm_store::StoreVersion,
) -> String {
    let platform = PlatformTuple::current();
    let file_link_input = collect_file_link_manifest_input(
        project_dir,
        pkg_content,
        store_version,
        LockRootPeerHint::FromContent(lock_content),
    );
    compute_install_hash_v10_streamed_with_manifests(
        pkg_content,
        |hasher| hasher.update(lock_content.as_bytes()),
        |hasher| file_link_input.feed_to_hasher(hasher),
        linker_mode,
        object_integrity_policy,
        &platform,
        InstallHashContext {
            dependency_engine_key: "none",
            security_analysis_policy,
        },
    )
}

/// Same semantics as [`check_install_state_with_content_and_config`] while
/// reusing a caller-parsed [`lpm_workspace::PackageJson`] and already-known
/// `workspace_detected` flag to avoid redundant JSON parsing and workspace
/// discovery on hot paths.
pub fn check_install_state_with_parsed_manifest(
    project_dir: &Path,
    pkg_content: &str,
    package: &lpm_workspace::PackageJson,
    cfg: &lpm_cli_config::GlobalConfig,
    workspace_detected: bool,
) -> InstallState {
    check_install_state_with_parsed_manifest_and_lazy_lockfile(
        project_dir,
        pkg_content,
        package,
        cfg,
        workspace_detected,
        None,
        None,
        !workspace_detected,
    )
}

/// Same semantics as [`check_install_state_with_parsed_manifest`] while
/// accepting an optional lockfile path override and lazy TOML provider so
/// workspace-wide verification keeps the mtime fast path alive and parses
/// `lpm.lock` at most once across all targets.
#[allow(clippy::too_many_arguments)]
pub fn check_install_state_with_parsed_manifest_and_lazy_lockfile(
    project_dir: &Path,
    pkg_content: &str,
    package: &lpm_workspace::PackageJson,
    cfg: &lpm_cli_config::GlobalConfig,
    workspace_detected: bool,
    lock_path_override: Option<&Path>,
    lazy_lock_content: Option<&mut dyn FnMut() -> Option<String>>,
    allow_mtime_fast_path: bool,
) -> InstallState {
    check_install_state_with_parsed_manifest_and_lazy_lockfile_with_security_state(
        project_dir,
        pkg_content,
        package,
        cfg,
        workspace_detected,
        lock_path_override,
        lazy_lock_content,
        allow_mtime_fast_path,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn check_install_state_with_parsed_manifest_and_lazy_lockfile_with_security_state(
    project_dir: &Path,
    pkg_content: &str,
    package: &lpm_workspace::PackageJson,
    cfg: &lpm_cli_config::GlobalConfig,
    workspace_detected: bool,
    lock_path_override: Option<&Path>,
    lazy_lock_content: Option<&mut dyn FnMut() -> Option<String>>,
    allow_mtime_fast_path: bool,
    precomputed_security_state: Option<&ReadonlySecurityVerificationState>,
) -> InstallState {
    let configured_linker = match if workspace_detected
        && package
            .lpm
            .as_ref()
            .and_then(|l| l.linker.as_deref())
            .is_none()
    {
        crate::linker_config::resolve_effective_linker_with_source(None, package, cfg, project_dir)
    } else {
        crate::linker_config::resolve_effective_linker_with_source_and_workspace(
            None,
            package,
            cfg,
            workspace_detected,
        )
    } {
        Ok((mode, _)) => mode,
        Err(_) => return invalid_linker_state(project_dir, pkg_content),
    };
    let state = lpm_common::read_text_file_capped(
        &project_dir.join(".lpm/install-hash"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .ok();
    let linker_mode = state
        .as_deref()
        .and_then(|recorded| resolve_recorded_linker_override(recorded, configured_linker))
        .unwrap_or(configured_linker);
    let object_integrity_policy = match lpm_cli_config::resolve_object_integrity_policy(cfg) {
        Ok(policy) => policy,
        Err(_) => return invalid_integrity_state(project_dir, pkg_content, linker_mode),
    };
    let security_analysis_policy =
        match crate::source_analysis_config::read_install_time_source_analysis(cfg) {
            Ok(true) => SecurityAnalysisPolicy::Enabled,
            Ok(false) => SecurityAnalysisPolicy::Disabled,
            Err(_) => return invalid_integrity_state(project_dir, pkg_content, linker_mode),
        };
    let Ok(engine_key) = crate::commands::install::dev_dependency_engine_key_with_workspace_hint(
        project_dir,
        state.as_deref(),
        workspace_detected,
    ) else {
        return invalid_integrity_state(project_dir, pkg_content, linker_mode);
    };
    let Ok(resolved_import_method) =
        crate::linker_config::resolve_effective_package_import_method(project_dir, cfg, None)
    else {
        return invalid_integrity_state(project_dir, pkg_content, linker_mode);
    };
    let mut install_state = check_install_state_with_paths(
        FreshnessPaths {
            project_dir,
            lockfile: None,
            lock_path_override,
            recorded_state: state.as_deref(),
            enforce_node_modules_mtime: true,
            allow_restamp_install_hash: false,
            manifest_already_parsed: true,
            resolved_import_method: Some(resolved_import_method),
        },
        pkg_content,
        linker_mode,
        object_integrity_policy,
        lpm_store::StoreVersion::from_env(),
        InstallHashContext {
            dependency_engine_key: &engine_key,
            security_analysis_policy,
        },
        allow_mtime_fast_path,
        lazy_lock_content,
    );
    if install_state.up_to_date
        && let Some(recorded) = state.as_deref()
    {
        let workspace_hint = if workspace_detected {
            crate::resolution_mode_config::WorkspaceRootHint::Discover
        } else {
            crate::resolution_mode_config::WorkspaceRootHint::Known(None)
        };
        let recorded_mode = parse_recorded_resolution_mode(recorded);
        let current_mode = crate::resolution_mode_config::resolve_resolution_mode_with_hint(
            project_dir,
            Some(package),
            workspace_hint,
            None,
            Some(cfg),
        );
        let security_matches = match precomputed_security_state {
            Some(sec) => sec.matches_preflight(parse_security_verification_line(recorded)),
            None => resolve_security_verification_readonly(cfg, Some(project_dir))
                .matches_preflight(parse_security_verification_line(recorded)),
        };
        if current_mode.ok() != Some(recorded_mode) || !security_matches {
            install_state.up_to_date = false;
        }
    }
    install_state
}

/// Same semantics as [`check_install_state_with_content`] while reusing a
/// caller-loaded [`lpm_cli_config::GlobalConfig`] to avoid reading
/// `~/.lpm/config.toml` twice on hot paths.
pub fn check_install_state_with_content_and_config(
    project_dir: &Path,
    pkg_content: &str,
    cfg: &lpm_cli_config::GlobalConfig,
) -> InstallState {
    check_install_state_with_content_and_config_inner(project_dir, pkg_content, cfg, false)
}

/// Like [`check_install_state_with_content_and_config`], but honors a recorded
/// one-run `--linker` override (`lo:<configured_linker>`) for run/dev freshness
/// checks as long as the project's configured linker has not changed.
pub fn check_install_state_with_content_and_config_for_verify_deps(
    project_dir: &Path,
    pkg_content: &str,
    cfg: &lpm_cli_config::GlobalConfig,
) -> InstallState {
    check_install_state_with_content_and_config_inner(project_dir, pkg_content, cfg, true)
}

fn check_install_state_with_content_and_config_inner(
    project_dir: &Path,
    pkg_content: &str,
    cfg: &lpm_cli_config::GlobalConfig,
    accept_one_run_linker_override: bool,
) -> InstallState {
    let configured_linker = match crate::linker_config::resolve_effective_linker_from_bytes(
        None,
        pkg_content,
        cfg,
        project_dir,
    ) {
        Ok(mode) => mode,
        Err(_) => return invalid_linker_state(project_dir, pkg_content),
    };
    let state = lpm_common::read_text_file_capped(
        &project_dir.join(".lpm/install-hash"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .ok();
    let linker_mode = if accept_one_run_linker_override {
        state
            .as_deref()
            .and_then(|recorded| resolve_recorded_linker_override(recorded, configured_linker))
            .unwrap_or(configured_linker)
    } else {
        configured_linker
    };
    let object_integrity_policy = match lpm_cli_config::resolve_object_integrity_policy(cfg) {
        Ok(policy) => policy,
        Err(_) => return invalid_integrity_state(project_dir, pkg_content, linker_mode),
    };
    let security_analysis_policy =
        match crate::source_analysis_config::read_install_time_source_analysis(cfg) {
            Ok(true) => SecurityAnalysisPolicy::Enabled,
            Ok(false) => SecurityAnalysisPolicy::Disabled,
            Err(_) => return invalid_integrity_state(project_dir, pkg_content, linker_mode),
        };
    let Ok(engine_key) =
        crate::commands::install::dev_dependency_engine_key(project_dir, state.as_deref())
    else {
        return invalid_integrity_state(project_dir, pkg_content, linker_mode);
    };
    let Ok(resolved_import_method) =
        crate::linker_config::resolve_effective_package_import_method(project_dir, cfg, None)
    else {
        return invalid_integrity_state(project_dir, pkg_content, linker_mode);
    };
    let mut install_state = check_install_state_with_paths(
        FreshnessPaths {
            project_dir,
            lockfile: None,
            lock_path_override: None,
            recorded_state: state.as_deref(),
            enforce_node_modules_mtime: true,
            allow_restamp_install_hash: true,
            manifest_already_parsed: false,
            resolved_import_method: Some(resolved_import_method),
        },
        pkg_content,
        linker_mode,
        object_integrity_policy,
        lpm_store::StoreVersion::from_env(),
        InstallHashContext {
            dependency_engine_key: &engine_key,
            security_analysis_policy,
        },
        true,
        None,
    );
    if install_state.up_to_date
        && let Some(recorded) = state.as_deref()
    {
        let parsed_pkg = serde_json::from_str::<lpm_workspace::PackageJson>(
            lpm_common::strip_utf8_bom_str(pkg_content),
        )
        .ok();
        let recorded_mode = parse_recorded_resolution_mode(recorded);
        let current_mode = crate::resolution_mode_config::resolve_resolution_mode(
            project_dir,
            parsed_pkg.as_ref(),
            None,
            None,
            Some(cfg),
        );
        if current_mode.ok() != Some(recorded_mode)
            || !resolve_security_verification_readonly(cfg, Some(project_dir))
                .matches_preflight(parse_security_verification_line(recorded))
        {
            install_state.up_to_date = false;
        }
    }
    install_state
}

/// Invalid-linker freshness signal. Shared by [`check_install_state`]
/// and [`check_install_state_with_content`]: when the env / config /
/// `package.json` linker chain has a syntactically invalid value, the
/// freshness predicate must NOT short-circuit as up-to-date — the
/// trailing install pipeline is the seam that surfaces the parse error.
///
/// Returns `up_to_date: false` (never up-to-date when config is
/// broken) with a `hash: Some(_)` placeholder computed against
/// `LinkerMode::Isolated`. The `Some` matters: `dev.rs::needs_install`
/// treats `hash: None` as "no package.json" and skips the install
/// step entirely, which would silently mask the linker error from a
/// user running `lpm dev`. With a placeholder hash, dev triggers the
/// install attempt that fails loud — same posture as `lpm install`.
fn invalid_linker_state(project_dir: &Path, pkg_content: &str) -> InstallState {
    let lock_content =
        crate::commands::install::workspace_lockfile::active_lockfile_content(project_dir);
    let file_link_bytes = collect_file_link_manifest_bytes_shared(
        project_dir,
        pkg_content,
        lpm_store::StoreVersion::from_env(),
    );
    let platform = PlatformTuple::current();
    let placeholder = compute_install_hash_v8(
        pkg_content,
        &lock_content,
        file_link_bytes.as_ref(),
        lpm_linker::LinkerMode::Isolated,
        ObjectIntegrityPolicy::Source,
        &platform,
    );
    InstallState {
        up_to_date: false,
        hash: Some(placeholder),
    }
}

fn invalid_integrity_state(
    project_dir: &Path,
    pkg_content: &str,
    linker_mode: lpm_linker::LinkerMode,
) -> InstallState {
    let lock_content =
        crate::commands::install::workspace_lockfile::active_lockfile_content(project_dir);
    let file_link_bytes = collect_file_link_manifest_bytes_shared(
        project_dir,
        pkg_content,
        lpm_store::StoreVersion::from_env(),
    );
    let platform = PlatformTuple::current();
    let placeholder = compute_install_hash_v8(
        pkg_content,
        &lock_content,
        file_link_bytes.as_ref(),
        linker_mode,
        ObjectIntegrityPolicy::Source,
        &platform,
    );
    InstallState {
        up_to_date: false,
        hash: Some(placeholder),
    }
}

/// Same as [`check_install_state_with_content`] but takes a
/// pre-resolved linker mode from the caller. Used by the install
/// pipeline, which already resolved the linker (and validated it
/// fail-loud) for its own dispatch — saves a duplicate resolution.
pub fn check_install_state_with_linker(
    project_dir: &Path,
    pkg_content: &str,
    linker_mode: lpm_linker::LinkerMode,
) -> InstallState {
    check_install_state_with_linker_and_integrity(
        project_dir,
        pkg_content,
        linker_mode,
        ObjectIntegrityPolicy::Source,
    )
}

/// Same as [`check_install_state_with_linker`] but also accepts the
/// resolved v2 object integrity policy. Used by the install pipeline,
/// which already resolved both config dimensions and needs the
/// freshness check to invalidate when either one changes.
pub fn check_install_state_with_linker_and_integrity(
    project_dir: &Path,
    pkg_content: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
) -> InstallState {
    check_install_state_with_linker_integrity_and_dependency_engine(
        project_dir,
        pkg_content,
        linker_mode,
        object_integrity_policy,
        "none",
        lpm_store::StoreVersion::from_env(),
    )
}

pub fn check_install_state_with_linker_integrity_and_dependency_engine(
    project_dir: &Path,
    pkg_content: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    dependency_engine_key: &str,
    store_version: lpm_store::StoreVersion,
) -> InstallState {
    check_install_state_with_linker_integrity_dependency_engine_and_security_analysis(
        project_dir,
        pkg_content,
        linker_mode,
        object_integrity_policy,
        dependency_engine_key,
        store_version,
        crate::source_analysis_config::DEFAULT_SECURITY_ANALYSIS_POLICY,
    )
}

pub fn check_install_state_with_linker_integrity_dependency_engine_and_security_analysis(
    project_dir: &Path,
    pkg_content: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    dependency_engine_key: &str,
    store_version: lpm_store::StoreVersion,
    security_analysis_policy: SecurityAnalysisPolicy,
) -> InstallState {
    check_install_state_with_recorded_state(
        project_dir,
        pkg_content,
        None,
        linker_mode,
        object_integrity_policy,
        dependency_engine_key,
        store_version,
        security_analysis_policy,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn check_install_state_with_recorded_state(
    project_dir: &Path,
    pkg_content: &str,
    recorded_state: Option<&str>,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    dependency_engine_key: &str,
    store_version: lpm_store::StoreVersion,
    security_analysis_policy: SecurityAnalysisPolicy,
) -> InstallState {
    check_install_state_with_paths(
        FreshnessPaths {
            recorded_state,
            project_dir,
            lockfile: None,
            lock_path_override: None,
            enforce_node_modules_mtime: true,
            allow_restamp_install_hash: true,
            manifest_already_parsed: false,
            resolved_import_method: None,
        },
        pkg_content,
        linker_mode,
        object_integrity_policy,
        store_version,
        InstallHashContext {
            dependency_engine_key,
            security_analysis_policy,
        },
        true,
        None,
    )
}

pub fn check_install_state_with_lockfile(
    project_dir: &Path,
    pkg_content: &str,
    lockfile: &lpm_lockfile::ProjectLockfile,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    store_version: lpm_store::StoreVersion,
    hash_context: InstallHashContext<'_>,
) -> InstallState {
    check_install_state_with_paths(
        FreshnessPaths {
            recorded_state: None,
            project_dir,
            lockfile: Some(lockfile),
            lock_path_override: None,
            enforce_node_modules_mtime: true,
            allow_restamp_install_hash: true,
            manifest_already_parsed: false,
            resolved_import_method: None,
        },
        pkg_content,
        linker_mode,
        object_integrity_policy,
        store_version,
        hash_context,
        false,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn check_install_state_with_paths(
    paths: FreshnessPaths<'_>,
    pkg_content: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    store_version: lpm_store::StoreVersion,
    hash_context: InstallHashContext<'_>,
    allow_mtime_fast_path: bool,
    lazy_lock_content: Option<&mut dyn FnMut() -> Option<String>>,
) -> InstallState {
    let mut state = check_recorded_install_state(
        paths,
        pkg_content,
        linker_mode,
        object_integrity_policy,
        store_version,
        hash_context,
        allow_mtime_fast_path,
        lazy_lock_content,
    );
    // A member bin left out because its script wasn't built yet changes
    // nothing an install records, so building it never makes one stale.
    if state.up_to_date && !lpm_linker::v2::workspace_member_bins_ready(paths.project_dir) {
        state.up_to_date = false;
    }
    state
}

#[allow(clippy::too_many_arguments)]
fn check_recorded_install_state(
    paths: FreshnessPaths<'_>,
    pkg_content: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    store_version: lpm_store::StoreVersion,
    hash_context: InstallHashContext<'_>,
    allow_mtime_fast_path: bool,
    lazy_lock_content: Option<&mut dyn FnMut() -> Option<String>>,
) -> InstallState {
    let project_dir = paths.project_dir;
    let platform = PlatformTuple::current();
    if allow_mtime_fast_path
        && let Some(state) = try_mtime_fast_path(
            paths,
            pkg_content,
            linker_mode,
            object_integrity_policy,
            &platform,
            store_version,
            hash_context,
        )
    {
        return state;
    }

    let lock_path = paths.lockfile_path();
    let hash_file = project_dir.join(".lpm").join("install-hash");
    let nm = project_dir.join("node_modules");

    let current_hash = if let Some(provider) = lazy_lock_content {
        let Some(content) = provider() else {
            return InstallState {
                up_to_date: false,
                hash: None,
            };
        };
        let file_link_input = collect_file_link_manifest_input(
            project_dir,
            pkg_content,
            store_version,
            LockRootPeerHint::FromContent(&content),
        );
        compute_install_hash_v10_streamed_with_manifests(
            pkg_content,
            |hasher| hasher.update(content.as_bytes()),
            |hasher| file_link_input.feed_to_hasher(hasher),
            linker_mode,
            object_integrity_policy,
            &platform,
            hash_context,
        )
    } else if let Some(project) = paths.lockfile {
        let uses_root_peer_providers = !project.lockfile.ambient_peer_installs.is_empty()
            || project.lockfile.importers.values().any(|s| {
                s.workspace_root_peer_providers_fingerprint.is_some()
                    || !s.ambient_peer_installs.is_empty()
            });
        let file_link_input = collect_file_link_manifest_input(
            project_dir,
            pkg_content,
            store_version,
            LockRootPeerHint::Known(uses_root_peer_providers),
        );
        compute_install_hash_v10_streamed_with_manifests(
            pkg_content,
            |hasher| {
                let _ = project.lockfile.stream_to_toml(|chunk| {
                    hasher.update(chunk);
                });
            },
            |hasher| file_link_input.feed_to_hasher(hasher),
            linker_mode,
            object_integrity_policy,
            &platform,
            hash_context,
        )
    } else {
        let lock_content =
            crate::commands::install::workspace_lockfile::active_lockfile_content(project_dir);
        let file_link_input = collect_file_link_manifest_input(
            project_dir,
            pkg_content,
            store_version,
            LockRootPeerHint::FromContent(&lock_content),
        );
        compute_install_hash_v10_streamed_with_manifests(
            pkg_content,
            |hasher| hasher.update(lock_content.as_bytes()),
            |hasher| file_link_input.feed_to_hasher(hasher),
            linker_mode,
            object_integrity_policy,
            &platform,
            hash_context,
        )
    };

    // Validate that package.json parses into the typed PackageJson struct —
    // the same deserialization the full install path uses via read_package_json().
    // A generic serde_json::Value check is NOT sufficient: it accepts invalid
    // LPM config values that the typed parse must still reject.
    //
    // The hash is still returned as Some so callers like dev.rs::needs_install()
    // know the file exists and can trigger a full install which surfaces the error.
    if !paths.manifest_already_parsed
        && serde_json::from_str::<lpm_workspace::PackageJson>(lpm_common::strip_utf8_bom_str(
            pkg_content,
        ))
        .is_err()
    {
        return InstallState {
            up_to_date: false,
            hash: Some(current_hash),
        };
    }

    // If any artifact is missing, we need install but still return the hash
    if !nm.exists() || !hash_file.exists() || !lock_path.exists() {
        return InstallState {
            up_to_date: false,
            hash: Some(current_hash),
        };
    }

    // D8c — layout-aware freshness gate. If the project is
    // on the legacy `node_modules/.lpm/` wrapper layout but the new
    // `<project>/.lpm/wrappers/` root is empty, the install is NOT
    // fresh regardless of hash/mtime match. This is the upgrade-in-
    // place path: user updated their `lpm-rs` binary without wiping
    // node_modules, hash still matches, but the wrapper layout is
    // owed a migration. Without this gate the top-of-`main` fast lane
    // would short-circuit and the migration code in `lpm install`
    // would never run.
    if lpm_linker::LayoutPaths::for_project(project_dir).needs_layout_migration() {
        return InstallState {
            up_to_date: false,
            hash: Some(current_hash),
        };
    }

    // v1 → virtual-store layout migration gate. After the default flip, an
    // upgrade-in-place user (still with
    // v1's `<project>/.lpm/wrappers/` or `<project>/.lpm/hoisted/`
    // populated) needs the install pipeline to run the v1→virtual-store wipe-
    // and-rebuild sequence. Without this gate the sync fast lane in
    // `main.rs` short-circuits with "up to date" and the user's
    // project stays on the legacy layout indefinitely. The dual-gate
    // shape mirrors D8c: legacy state populated + new
    // store version active = freshness reset.
    //
    // Detection mirrors the install-pipeline's
    // [`commands::install::needs_virtual_store_migration`] but is duplicated
    // here intentionally: importing the install module from
    // install_state would create a cyclic-ish coupling for one
    // two-line predicate, and the predicate is small enough that
    // drift won't realistically diverge.
    if store_version.uses_virtual_store() {
        let legacy_isolated = project_dir.join(".lpm").join("wrappers");
        let legacy_hoisted = project_dir.join(".lpm").join("hoisted");
        if legacy_isolated.exists() || legacy_hoisted.exists() {
            return InstallState {
                up_to_date: false,
                hash: Some(current_hash),
            };
        }
    }
    if project_uses_other_virtual_store(project_dir, store_version) {
        return InstallState {
            up_to_date: false,
            hash: Some(current_hash),
        };
    }

    // Hash comparison — read only the first line of the file so v1 (bare
    // hash) and v2 (hash + mtime line) formats both parse identically.
    let owned;
    let cached_hash_file = if let Some(recorded) = paths.recorded_state {
        recorded
    } else {
        let Ok(content) =
            lpm_common::read_text_file_capped(&hash_file, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
        else {
            return InstallState {
                up_to_date: false,
                hash: Some(current_hash),
            };
        };
        owned = content;
        &owned
    };
    let cached_hash = cached_hash_file.lines().next().unwrap_or("").trim();
    if cached_hash != current_hash
        || !layout_epoch_current(cached_hash_file)
        || !bin_shims_current(cached_hash_file)
        || !store_keys_current(cached_hash_file)
        || !install_script_rules_current(cached_hash_file)
        || !workspace_links_current(cached_hash_file, project_dir)
        || !strict_hoist_and_virtual_store_current(
            cached_hash_file,
            project_dir,
            pkg_content,
            linker_mode,
        )
        || !package_import_method_current_with_resolved(
            cached_hash_file,
            project_dir,
            paths.resolved_import_method,
        )
        || !unshared_packages_current(cached_hash_file, project_dir, pkg_content, || {
            project_dir.join(lpm_lockfile::LOCKFILE_NAME).exists()
        })
        || !patched_dependencies_current(cached_hash_file, project_dir, pkg_content)
    {
        return InstallState {
            up_to_date: false,
            hash: Some(current_hash),
        };
    }

    if obsolete_binary_lockfile_remains(&lock_path) {
        return InstallState {
            up_to_date: false,
            hash: Some(current_hash),
        };
    }

    let up_to_date = if paths.enforce_node_modules_mtime {
        // Shallow mtime + directory/manifest/subdir stamp check: if node_modules,
        // its virtual store, its ownership manifest, or any watched scope/bin/nested
        // subdir changed since install-hash, verify all LPM-owned entries and
        // workspace links are still present and no foreign manager took over
        // before treating the install as stale.
        let tracked_store = tracked_virtual_store_dir(
            paths.project_dir,
            cached_hash_file,
            linker_mode,
            store_version,
        );
        let nm_probe = probe_real_dir_stamp(&nm);
        let store_probe = tracked_store.as_deref().and_then(probe_real_dir_stamp);
        let current_dir_stamp = nm_probe.map(|(nm_mtime_ns, nm_nlink, _)| {
            let (store_mtime_ns, store_nlink) =
                store_probe.map_or((0, 0), |(s_ns, s_nlink, _)| (s_ns, s_nlink));
            InstallDirStamp {
                nm_mtime_ns,
                nm_nlink,
                store_mtime_ns,
                store_nlink,
            }
        });
        let recorded_dir_stamp = parse_install_dir_stamp(cached_hash_file);
        let recorded_manifest_stamp = parse_ownership_manifest_stamp(cached_hash_file);
        let om_parse_failed = recorded_manifest_stamp.is_none()
            && cached_hash_file.lines().any(|line| line.starts_with("om:"));
        let (manifest_check, manifest_path_present) = if om_parse_failed {
            (None, false)
        } else {
            match recorded_manifest_stamp.as_ref() {
                Some(rec) => (
                    Some(check_ownership_manifest_stamp(
                        paths.project_dir,
                        linker_mode,
                        rec,
                    )),
                    true,
                ),
                None => (
                    None,
                    probe_ownership_manifest_meta(paths.project_dir, linker_mode).1,
                ),
            }
        };
        let has_manifest = manifest_path_present;
        let (manifest_tampered, manifest_metadata_drifted, refreshed_manifest_stamp) =
            if om_parse_failed {
                (true, false, None)
            } else {
                match manifest_check {
                    Some(ManifestStampCheck::TamperedOrMissing) => (true, false, None),
                    Some(ManifestStampCheck::MetadataOnlyDrift(refreshed)) => {
                        (false, true, Some(refreshed))
                    }
                    Some(ManifestStampCheck::Unchanged) | None => (false, false, None),
                }
            };
        if manifest_tampered {
            false
        } else {
            let recorded_subdir_stamp = parse_install_subdir_stamp(cached_hash_file);
            let subdir_parse_failed = cached_hash_file.lines().any(|line| line.starts_with("sd:"))
                && recorded_subdir_stamp.is_none();
            let (subdir_stamp_changed, subdir_max_mtime_ns) = if subdir_parse_failed {
                (true, None)
            } else {
                verify_install_subdir_stamp(&nm, recorded_subdir_stamp.as_ref())
            };
            match (
                nm_probe.map(|(_, _, t)| t),
                std::fs::symlink_metadata(&hash_file),
            ) {
                (Some(nm_t), Ok(hash_lmeta)) => {
                    let is_regular =
                        hash_lmeta.is_file() && !lpm_common::is_symlink_or_junction(&hash_lmeta);
                    let hash_meta_result = if is_regular {
                        Ok(hash_lmeta)
                    } else {
                        std::fs::metadata(&hash_file)
                    };
                    match hash_meta_result.and_then(|m| m.modified().map(|t| (m, t))) {
                        Ok((hash_meta, hash_t)) => {
                            let hash_ns = mtime_ns_from_metadata(&hash_meta).unwrap_or(0);
                            let store_mtime = store_probe.map(|(_, _, t)| t);
                            let nm_mtime_advanced = nm_t > hash_t;
                            let store_mtime_advanced =
                                store_mtime.is_some_and(|store_t| store_t > hash_t);
                            let subdir_mtime_advanced =
                                subdir_max_mtime_ns.is_some_and(|st| st > hash_ns);
                            let nm_stamp_changed = match (recorded_dir_stamp, current_dir_stamp) {
                                (Some(rec), Some(cur)) => {
                                    (rec.nm_mtime_ns != 0 && cur.nm_mtime_ns == 0)
                                        || cur.nm_mtime_ns > rec.nm_mtime_ns
                                        || cur.nm_nlink != rec.nm_nlink
                                        || (has_manifest && cur.nm_mtime_ns != rec.nm_mtime_ns)
                                }
                                (Some(_), None) => true,
                                _ => false,
                            };
                            let store_stamp_changed = match (recorded_dir_stamp, current_dir_stamp)
                            {
                                (Some(rec), Some(cur)) => {
                                    (rec.store_mtime_ns != 0 && cur.store_mtime_ns == 0)
                                        || cur.store_mtime_ns != rec.store_mtime_ns
                                        || cur.store_nlink != rec.store_nlink
                                }
                                (Some(_), None) => true,
                                _ => false,
                            };
                            let same_tick_with_manifest = has_manifest
                                && (nm_t == hash_t
                                    || store_mtime.is_some_and(|store_t| store_t == hash_t)
                                    || subdir_max_mtime_ns.is_some_and(|st| st == hash_ns));
                            let needs_upgrade_stamp_migration = has_manifest
                                && (recorded_dir_stamp.is_none()
                                    || recorded_manifest_stamp.is_none());
                            let needs_intactness_check = nm_mtime_advanced
                                || store_mtime_advanced
                                || subdir_mtime_advanced
                                || nm_stamp_changed
                                || store_stamp_changed
                                || subdir_stamp_changed
                                || manifest_metadata_drifted
                                || same_tick_with_manifest
                                || needs_upgrade_stamp_migration;
                            if !needs_intactness_check {
                                let foreign_marker_present = (recorded_dir_stamp.is_none()
                                    || nm_t >= hash_t)
                                    && lpm_linker::v2::detect_foreign_package_manager(
                                        paths.project_dir,
                                    )
                                    .is_some();
                                if foreign_marker_present {
                                    false
                                } else {
                                    !(store_version.uses_virtual_store()
                                        && owned_package_symlinks_broken(&nm))
                                }
                            } else if store_version.uses_virtual_store()
                                && owned_package_symlinks_broken(&nm)
                            {
                                false
                            } else {
                                let store_check_cutoff = if store_mtime_advanced
                                    || store_stamp_changed
                                    || needs_upgrade_stamp_migration
                                    || store_mtime.is_some_and(|store_t| store_t == hash_t)
                                {
                                    None
                                } else {
                                    Some(hash_t)
                                };
                                // Capture watched-subdir and upgrade-migration manifest
                                // stamps BEFORE intactness verification so any mutation
                                // racing concurrently with verification is never stamped
                                // as verified.
                                let (pre_check_subdir, pre_check_subdir_max_mtime_ns) =
                                    if paths.allow_restamp_install_hash && is_regular {
                                        match capture_install_subdir_stamp_with_max_mtime(
                                            paths.project_dir,
                                            &nm,
                                            Some(pkg_content),
                                        ) {
                                            Some((stamp, max_mtime_ns)) => {
                                                (Some(stamp), Some(max_mtime_ns))
                                            }
                                            None => (None, None),
                                        }
                                    } else {
                                        (None, None)
                                    };
                                let pre_check_upgrade_manifest_stamp = if paths
                                    .allow_restamp_install_hash
                                    && is_regular
                                    && needs_upgrade_stamp_migration
                                {
                                    capture_ownership_manifest_stamp(paths.project_dir, linker_mode)
                                } else {
                                    None
                                };
                                if node_modules_entries_intact_after_cache_write(
                                    paths.project_dir,
                                    &nm,
                                    store_check_cutoff,
                                ) {
                                    // Full cryptographic lockfile + package.json verification has
                                    // already succeeded above, so self-healing `.lpm/install-hash`
                                    // stamps under the project lock after an intact check returns
                                    // subsequent noop runs (including upgraded records and coarse
                                    // same-tick collisions) to the O(1) fast lane.
                                    let now = std::time::SystemTime::now();
                                    let now_ns = now
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .ok()
                                        .and_then(|d| u64::try_from(d.as_nanos()).ok());
                                    let manifest_stamp_for_heal = refreshed_manifest_stamp
                                        .or(pre_check_upgrade_manifest_stamp)
                                        .or_else(|| recorded_manifest_stamp.clone());
                                    let subdirs_not_future = now_ns.is_some_and(|n| {
                                        subdir_max_mtime_ns.is_none_or(|st| st <= n)
                                            && pre_check_subdir_max_mtime_ns
                                                .is_none_or(|st| st <= n)
                                            && manifest_stamp_for_heal
                                                .as_ref()
                                                .is_none_or(|om| om.mtime_ns <= n)
                                    });
                                    if paths.allow_restamp_install_hash
                                        && is_regular
                                        && nm_t <= now
                                        && store_mtime.is_none_or(|st| st <= now)
                                        && subdirs_not_future
                                    {
                                        let needs_stamp_self_heal = recorded_dir_stamp.is_none()
                                            || nm_stamp_changed
                                            || store_stamp_changed
                                            || subdir_stamp_changed
                                            || manifest_metadata_drifted
                                            || nm_mtime_advanced
                                            || store_mtime_advanced
                                            || subdir_mtime_advanced
                                            || needs_upgrade_stamp_migration
                                            || (same_tick_with_manifest && now > hash_t);
                                        if needs_stamp_self_heal {
                                            if let Some(cur) = current_dir_stamp {
                                                update_install_hash_stamps(
                                                    paths.project_dir,
                                                    cached_hash_file,
                                                    cur,
                                                    manifest_stamp_for_heal.as_ref(),
                                                    pre_check_subdir.as_ref(),
                                                    &hash_meta,
                                                );
                                            } else if nm_mtime_advanced || store_mtime_advanced {
                                                let target_mtime = match store_mtime {
                                                    Some(st) if st > nm_t => st,
                                                    _ => nm_t,
                                                };
                                                restamp_install_hash_mtime(
                                                    &hash_file,
                                                    target_mtime,
                                                    &hash_meta,
                                                );
                                            }
                                        }
                                    }
                                    true
                                } else {
                                    false
                                }
                            }
                        }
                        Err(_) => false,
                    }
                }
                _ => false,
            }
        }
    } else if store_version.uses_virtual_store() && owned_package_symlinks_broken(&nm) {
        false
    } else {
        nm.is_dir()
    };

    InstallState {
        up_to_date,
        hash: Some(current_hash),
    }
}

/// Advance a verified regular `.lpm/install-hash` file's mtime to `target_mtime`
/// (the observed `node_modules` mtime) after full cryptographic hash verification
/// and post-cache-write intactness verification succeed, so subsequent noop runs
/// return to the O(1) mtime fast lane. Never follows symlinks and verifies file
/// identity before touching mtime.
fn restamp_install_hash_mtime(
    hash_file: &Path,
    target_mtime: std::time::SystemTime,
    expected_meta: &std::fs::Metadata,
) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        let Ok(file) = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(hash_file)
        else {
            return;
        };
        let Ok(opened_meta) = file.metadata() else {
            return;
        };
        if opened_meta.is_file()
            && opened_meta.dev() == expected_meta.dev()
            && opened_meta.ino() == expected_meta.ino()
        {
            let _ = file.set_modified(target_mtime);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
        };
        let _ = expected_meta;
        let Ok(file) = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(hash_file)
        else {
            return;
        };
        if let Ok(opened_meta) = file.metadata()
            && opened_meta.is_file()
            && !lpm_common::is_symlink_or_junction(&opened_meta)
        {
            let _ = file.set_modified(target_mtime);
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (hash_file, target_mtime, expected_meta);
    }
}

/// Fast-lane probe catching wiped or partially deleted virtual/global stores
/// (for example `lpm store clean` without touching `node_modules` mtime).
///
/// Verifies `node_modules/.lpm` resolves to a directory if present without
/// parsing `.manifest.json`, then checks every top-level and `@scope/*`
/// package symlink/junction in `nm` so intact self-reference, workspace, or
/// earlier store links can never hide a later dangling dependency.
pub fn owned_package_symlinks_broken(nm: &Path) -> bool {
    let local_lpm = nm.join(".lpm");
    if std::fs::symlink_metadata(&local_lpm).is_ok() && !local_lpm.is_dir() {
        return true;
    }

    let Ok(entries) = std::fs::read_dir(nm) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let Some((is_link, is_dir)) = dir_entry_link_or_dir(&entry, &path) else {
            continue;
        };
        if is_link {
            if !path.exists() {
                return true;
            }
            continue;
        }
        if name_str.starts_with('@')
            && is_dir
            && let Ok(scoped_entries) = std::fs::read_dir(&path)
        {
            for scoped in scoped_entries.flatten() {
                if scoped
                    .file_name()
                    .to_str()
                    .is_none_or(|s| s.starts_with('.'))
                {
                    continue;
                }
                let sp = scoped.path();
                if let Some((true, _)) = dir_entry_link_or_dir(&scoped, &sp)
                    && !sp.exists()
                {
                    return true;
                }
            }
        }
    }
    false
}

fn dir_entry_link_or_dir(entry: &std::fs::DirEntry, path: &Path) -> Option<(bool, bool)> {
    #[cfg(not(windows))]
    {
        let _ = path;
        let ft = entry.file_type().ok()?;
        Some((ft.is_symlink(), ft.is_dir()))
    }
    #[cfg(windows)]
    {
        let _ = entry;
        let meta = std::fs::symlink_metadata(path).ok()?;
        Some((lpm_common::is_symlink_or_junction(&meta), meta.is_dir()))
    }
}

pub fn node_modules_entries_intact_after_cache_write(
    project_dir: &Path,
    nm: &Path,
    hash_mtime: Option<std::time::SystemTime>,
) -> bool {
    node_modules_entries_intact_with_shared_store_cache(project_dir, nm, hash_mtime, None)
}

pub(crate) fn node_modules_entries_intact_with_shared_store_cache(
    project_dir: &Path,
    nm: &Path,
    hash_mtime: Option<std::time::SystemTime>,
    mut verified_shared_store: Option<(&Path, &mut std::collections::HashSet<String>)>,
) -> bool {
    if lpm_linker::v2::detect_foreign_package_manager(project_dir).is_some() {
        return false;
    }
    if !lpm_linker::v2::workspace_member_bin_shims_intact(project_dir) {
        return false;
    }
    let bin_dir = nm.join(".bin");
    let hoisted_path = lpm_linker::v2::hoisted_v2_manifest_path(project_dir);
    if hoisted_path.symlink_metadata().is_ok() {
        let Some(hoisted_manifest) = lpm_linker::v2::HoistedV2Manifest::read_from(project_dir)
        else {
            return false;
        };
        let mut hoisted_root_entries =
            std::collections::HashSet::with_capacity(hoisted_manifest.entries.len());
        for entry in &hoisted_manifest.entries {
            let mut path = nm.to_path_buf();
            for seg in entry.rel_path.split('/') {
                path.push(seg);
            }
            let Ok(lmeta) = std::fs::symlink_metadata(&path) else {
                return false;
            };
            if entry.kind == "linked" {
                if !lpm_common::is_symlink_or_junction(&lmeta) || !path.exists() {
                    return false;
                }
            } else if !lmeta.is_dir() || lpm_common::is_symlink_or_junction(&lmeta) {
                return false;
            }
            if !entry.rel_path.contains("/node_modules/") {
                hoisted_root_entries.insert(entry.rel_path.as_str());
            }
        }
        if !declared_workspace_links_intact(project_dir, nm, |name| {
            hoisted_root_entries.contains(name)
        }) {
            return false;
        }
        return bin_shims_intact(
            project_dir,
            &bin_dir,
            hoisted_manifest.bin_shims.as_deref(),
            None,
        );
    }
    let Some(manifest) = lpm_linker::v2::ProjectOwnershipManifest::read_from(project_dir) else {
        return false;
    };
    if !declared_workspace_links_intact(project_dir, nm, |name| {
        manifest.root_entries.contains(name)
    }) {
        return false;
    }
    let Some(store_root) = manifest.resolve_virtual_store_root(project_dir) else {
        return false;
    };
    let Ok(canon_store_root) = store_root.canonicalize() else {
        return false;
    };
    if manifest.is_global_virtual_store()
        && !lpm_common::modules_yaml::lpm_modules_yaml_names_store(nm, &canon_store_root)
    {
        return false;
    }
    // Skip O(graph) store-key stats when the virtual store directory itself was
    // not modified after install-hash; removing a store key updates its mtime.
    let store_root_modified_since_hash = match (
        hash_mtime,
        std::fs::metadata(&store_root)
            .and_then(|m| m.modified())
            .ok(),
    ) {
        (Some(hash_t), Some(store_t)) => store_t >= hash_t,
        _ => true,
    };
    if store_root_modified_since_hash {
        let use_shared_cache = verified_shared_store
            .as_ref()
            .is_some_and(|(shared_canon, _)| canon_store_root.as_path() == *shared_canon);
        if use_shared_cache {
            let (_, verified_keys) = verified_shared_store
                .as_mut()
                .expect("checked shared store cache presence");
            for key in &manifest.store_keys {
                if verified_keys.contains(key) {
                    continue;
                }
                let ok = store_root
                    .join(key)
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m));
                if !ok {
                    return false;
                }
                verified_keys.insert(key.clone());
            }
        } else if !manifest.store_keys.iter().all(|key| {
            store_root
                .join(key)
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
        }) {
            return false;
        }
    }
    // A build script's package is replaced in place, so an entry can be there
    // without its package.
    if store_root_modified_since_hash
        && manifest.is_global_virtual_store()
        && !manifest.store_keys.iter().all(|key| {
            lpm_linker::v2::store_key_package_dir(&store_root, key)
                .is_none_or(|package| package.symlink_metadata().is_ok())
        })
    {
        return false;
    }
    let mut canon_project_dir: Option<Option<std::path::PathBuf>> = None;
    let mut project_pkg_name: Option<Option<String>> = None;
    for entry in &manifest.root_entries {
        let entry_path = nm.join(entry);
        if entry.contains('/') {
            let Some(scope_dir) = entry_path.parent() else {
                return false;
            };
            let Ok(scope_meta) = std::fs::symlink_metadata(scope_dir) else {
                return false;
            };
            if !scope_meta.is_dir() || lpm_common::is_symlink_or_junction(&scope_meta) {
                return false;
            }
        }
        let Ok(lmeta) = std::fs::symlink_metadata(&entry_path) else {
            return false;
        };
        if !lpm_common::is_symlink_or_junction(&lmeta) {
            return false;
        }
        let Ok(meta) = std::fs::metadata(&entry_path) else {
            return false;
        };
        if !meta.is_dir() {
            return false;
        }
        if root_entry_resolves_in_store(&entry_path, &canon_store_root, &manifest.store_keys) {
            continue;
        }
        let canon_proj = canon_project_dir.get_or_insert_with(|| project_dir.canonicalize().ok());
        let is_self_ref = canon_proj
            .as_ref()
            .is_some_and(|proj| entry_path.canonicalize().is_ok_and(|canon| &canon == proj))
            && project_pkg_name
                .get_or_insert_with(|| package_manifest_name(project_dir))
                .as_deref()
                == Some(entry.as_str());
        if !is_self_ref {
            return false;
        }
    }
    bin_shims_intact(
        project_dir,
        &bin_dir,
        manifest.bin_shims.as_deref(),
        Some(&canon_store_root),
    )
}

/// Returns `true` when a dangling `.bin` symlink points into an existing local
/// linked package directory outside `node_modules/` and the virtual store (for
/// example, a `link:` or workspace dependency whose `dist/` was temporarily
/// cleaned), while rejecting dangling symlinks pointing into `.lpm/`, hoisted
/// workspace `node_modules/`, ancestors of `project_dir`, or arbitrary
/// nonexistent paths.
fn dangling_bin_shim_points_to_local_linked_dir(
    project_dir: &Path,
    bin_dir: &Path,
    shim_path: &Path,
    canon_store_root: Option<&Path>,
) -> bool {
    let Ok(canon_project) = project_dir.canonicalize() else {
        return false;
    };
    let Ok(raw_target) = std::fs::read_link(shim_path) else {
        return false;
    };
    let resolved = if raw_target.is_absolute() {
        raw_target
    } else {
        bin_dir.join(raw_target)
    };
    let mut ancestor = resolved.parent();
    let mut canon_ancestor = None;
    for _ in 0..16 {
        let Some(dir) = ancestor else {
            break;
        };
        if let Ok(canon) = dir.canonicalize() {
            if canon.is_dir() {
                canon_ancestor = Some(canon);
            }
            break;
        }
        ancestor = dir.parent();
    }
    let Some(canon_ancestor) = canon_ancestor else {
        return false;
    };
    let Some(canon_nm) = bin_dir.parent().and_then(|p| p.canonicalize().ok()) else {
        return false;
    };
    if canon_ancestor.starts_with(&canon_nm) {
        return false;
    }
    if canon_store_root.is_some_and(|store| canon_ancestor.starts_with(store)) {
        return false;
    }
    if canon_project.starts_with(&canon_ancestor) {
        return false;
    }
    // Reject targets resolving inside another `node_modules` tree (such as a
    // hoisted workspace `<ws>/node_modules/<pkg>`) outside any shared prefix
    // with `canon_project`.
    let mut proj_comps = canon_project.components().peekable();
    let mut anc_comps = canon_ancestor.components().peekable();
    while let (Some(p), Some(a)) = (proj_comps.peek(), anc_comps.peek()) {
        if p == a {
            proj_comps.next();
            anc_comps.next();
        } else {
            break;
        }
    }
    if anc_comps
        .any(|comp| matches!(comp, std::path::Component::Normal(seg) if seg == "node_modules"))
    {
        return false;
    }
    let mut probe = Some(canon_ancestor.as_path());
    for _ in 0..16 {
        let Some(dir) = probe else {
            break;
        };
        if canon_project.starts_with(dir) {
            break;
        }
        if dir.join("package.json").is_file() {
            return true;
        }
        probe = dir.parent();
    }
    false
}

/// Verify recorded root `.bin` shims. Returns `false` for pre-upgrade
/// manifests lacking `bin_shims` (`None`) so a one-time relink records them,
/// requires a real non-symlink `.bin` directory whenever shims are present,
/// rejects real directories at `.bin/<shim>`, and requires symlinks to resolve
/// to regular files unless temporarily dangling into a local linked package
/// directory outside `.lpm/`.
fn bin_shims_intact(
    project_dir: &Path,
    bin_dir: &Path,
    bin_shims: Option<&[String]>,
    canon_store_root: Option<&Path>,
) -> bool {
    let Some(shims) = bin_shims else {
        return false;
    };
    if shims.is_empty() {
        return true;
    }
    if !is_real_dir_nofollow(bin_dir) {
        return false;
    }
    shims.iter().all(|shim| {
        let shim_path = bin_dir.join(shim);
        match std::fs::metadata(&shim_path) {
            Ok(meta) => meta.is_file(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::symlink_metadata(&shim_path).is_ok_and(|lmeta| {
                    lpm_common::is_symlink_or_junction(&lmeta)
                        && dangling_bin_shim_points_to_local_linked_dir(
                            project_dir,
                            bin_dir,
                            &shim_path,
                            canon_store_root,
                        )
                })
            }
            Err(_) => false,
        }
    })
}

fn spec_is_workspace_link(spec: &str) -> bool {
    let trimmed = spec.trim();
    trimmed.starts_with("workspace:")
        || (trimmed.starts_with("npm:") && trimmed.contains("@workspace:"))
}

fn spec_links_to_workspace_member(
    name: &str,
    spec: &str,
    workspace_members: &std::collections::HashMap<&str, &str>,
) -> bool {
    if spec_is_workspace_link(spec) {
        return true;
    }
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return false;
    }
    let (target_name, range_str) = if let Some(rest) = trimmed.strip_prefix("npm:") {
        match rest.rsplit_once('@') {
            Some((pkg, range)) if !pkg.is_empty() && !range.is_empty() => (pkg, range),
            _ => return false,
        }
    } else {
        (name, trimmed)
    };
    let Some(member_version_str) = workspace_members.get(target_name) else {
        return false;
    };
    if range_str == "*" || range_str == "latest" {
        return true;
    }
    let Ok(range) = lpm_resolver::NpmRange::parse(range_str) else {
        return false;
    };
    let Ok(version) = lpm_resolver::NpmVersion::parse(member_version_str) else {
        return false;
    };
    range.satisfies(&version)
}

fn declared_workspace_links_intact(
    project_dir: &Path,
    nm: &Path,
    is_tracked_root_entry: impl Fn(&str) -> bool,
) -> bool {
    let pkg_path = project_dir.join("package.json");
    let Ok(content) =
        lpm_common::read_text_file_capped(&pkg_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return true;
    };
    let Ok(pkg) = serde_json::from_str::<lpm_workspace::PackageJson>(
        lpm_common::strip_utf8_bom_str(&content),
    ) else {
        return true;
    };
    let omit_dev = lpm_common::read_file_capped(
        &omit_install_state_path(project_dir),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .ok()
    .and_then(|raw| serde_json::from_slice::<OmitInstallState>(&raw).ok())
    .is_some_and(|state| state.omit_dev);
    let deps_iter = pkg.dependencies.iter().chain(
        if omit_dev {
            None
        } else {
            Some(pkg.dev_dependencies.iter())
        }
        .into_iter()
        .flatten(),
    );

    let link_intact = |name: &str| {
        let link_path = nm.join(name);
        std::fs::metadata(&link_path).is_ok_and(|meta| meta.is_dir())
    };

    // Only probe non-`workspace:` dependencies absent from the ownership
    // manifest (workspace member symlinks are linked outside `root_entries`),
    // avoiding per-dependency syscalls on healthy standalone/hoisted installs.
    let mut broken_non_workspace_deps: Vec<(&str, &str)> = Vec::new();
    for (name, spec) in deps_iter {
        if pkg.optional_dependencies.contains_key(name)
            || !lpm_common::is_safe_node_modules_entry_name(name)
        {
            continue;
        }
        if spec_is_workspace_link(spec) {
            if !link_intact(name) {
                return false;
            }
        } else if !is_tracked_root_entry(name) && !link_intact(name) {
            broken_non_workspace_deps.push((name.as_str(), spec.as_str()));
        }
    }

    if broken_non_workspace_deps.is_empty() {
        return true;
    }

    let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten();
    let workspace_members: std::collections::HashMap<&str, &str> = workspace
        .as_ref()
        .map(|ws| {
            ws.members
                .iter()
                .filter(|m| !lpm_workspace::is_same_directory(&m.path, project_dir))
                .filter_map(|m| {
                    let name = m.package.name.as_deref()?;
                    Some((name, m.package.workspace_version()))
                })
                .collect()
        })
        .unwrap_or_default();

    for (name, spec) in broken_non_workspace_deps {
        if spec_links_to_workspace_member(name, spec, &workspace_members) {
            return false;
        }
    }
    true
}

fn root_entry_resolves_in_store(
    entry_path: &Path,
    canon_store_root: &Path,
    store_keys: &std::collections::BTreeSet<String>,
) -> bool {
    let Ok(raw_target) = std::fs::read_link(entry_path) else {
        return false;
    };
    let Some(link_parent) = entry_path.parent() else {
        return false;
    };
    // Inspect the first hop rather than canonicalizing the full chain so
    // LinkedDirectory entries (whose second hop inside `.lpm/<key>/node_modules/<pkg>`
    // points to a workspace or local directory) remain valid.
    let first_hop = if raw_target.is_absolute() {
        lpm_common::lexically_clean(&raw_target)
    } else {
        lpm_common::lexically_clean(&link_parent.join(&raw_target))
    };
    let Some(first_hop_parent) = first_hop.parent() else {
        return false;
    };
    let Ok(canon_parent) = first_hop_parent.canonicalize() else {
        return false;
    };
    let Ok(rel) = canon_parent.strip_prefix(canon_store_root) else {
        return false;
    };
    let mut comps = rel.components();
    let Some(std::path::Component::Normal(key)) = comps.next() else {
        return false;
    };
    let Some(key_str) = key.to_str() else {
        return false;
    };
    if !store_keys.contains(key_str) {
        return false;
    }
    if !matches!(
        comps.next(),
        Some(std::path::Component::Normal(seg)) if seg == "node_modules"
    ) {
        return false;
    }
    match comps.next() {
        None => true,
        Some(std::path::Component::Normal(scope))
            if scope.to_str().is_some_and(|s| s.starts_with('@')) =>
        {
            comps.next().is_none()
        }
        _ => false,
    }
}

fn package_manifest_name(pkg_dir: &Path) -> Option<String> {
    let content = lpm_common::read_text_file_capped(
        &pkg_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    let doc =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&content)).ok()?;
    doc.get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Whether the install recorded in `install_hash` wrote command shims the
/// way this release does. On Windows a project linked before `.cmd` shims
/// named their targets from `%dp0%` has shims that break for a non-ASCII
/// user folder, or none at all under a path with `'` or `&`, so it is linked
/// again once; elsewhere shims haven't changed.
fn bin_shims_current(install_hash: &str) -> bool {
    !cfg!(windows)
        || install_hash
            .lines()
            .any(|line| line.strip_prefix("s:") == Some(lpm_linker::BIN_SHIM_FORMAT))
}

/// Whether the install recorded in `install_hash` linked the project to
/// store entries under the key schema this release derives. Entries under
/// an earlier schema are not found again, and one written before a key
/// covered its package's bytes may hold what another project installed, so
/// the project is linked again once.
fn store_keys_current(install_hash: &str) -> bool {
    install_hash
        .lines()
        .any(|line| line.strip_prefix("k:") == Some(lpm_store::v2::GraphKey::SCHEMA_VERSION))
}

/// Whether the install recorded in `install_hash` read its packages'
/// install-time scripts under the rules this release reads them by (see
/// [`lpm_security::INSTALL_SCRIPT_RULES`]).
fn install_script_rules_current(install_hash: &str) -> bool {
    install_hash
        .lines()
        .any(|line| line.strip_prefix("r:") == Some(lpm_security::INSTALL_SCRIPT_RULES))
}

/// How a project links workspace members. Under layout 4 every linker
/// links a workspace member, and a project's own workspace peers, to the
/// member's directory, and the root's `node_modules` holds only the root's
/// own dependencies. A workspace project linked under an earlier layout may
/// hold store copies of members, which miss edits to their files, or, at a
/// workspace root, links made for members, so it is linked again once.
pub const WORKSPACE_LINK_LAYOUT: &str = "4";

/// Whether the install recorded in `install_hash` linked workspace members
/// under [`WORKSPACE_LINK_LAYOUT`]. A project outside any workspace links
/// none, so any layout is current for it. Telling which, for a record
/// without the layout, reads only the manifests up the directory tree, and
/// a project whose workspace can't be read counts as linked under an
/// earlier layout.
fn workspace_links_current(install_hash: &str, project_dir: &Path) -> bool {
    install_hash
        .lines()
        .any(|line| line.strip_prefix("w:") == Some(WORKSPACE_LINK_LAYOUT))
        || matches!(
            crate::workspace_discovery_cache::find_workspace_root(project_dir),
            Ok(None)
        )
}

/// Whether the install recorded in `install_hash` gave the project the
/// package copies its manifests and patches ask for now (see
/// [`crate::unshared_packages`]). A copied project's record describes the
/// original's copies, and one an earlier release wrote describes none, so
/// either project is linked again.
fn unshared_packages_current(
    install_hash: &str,
    project_dir: &Path,
    manifest: &str,
    has_own_lockfile: impl FnOnce() -> bool,
) -> bool {
    let recorded = install_hash
        .lines()
        .find_map(|line| line.strip_prefix("u:"));
    crate::unshared_packages::record_is_current(recorded, project_dir, manifest, has_own_lockfile)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InstallDirStamp {
    nm_mtime_ns: u64,
    nm_nlink: u64,
    store_mtime_ns: u64,
    store_nlink: u64,
}

impl InstallDirStamp {
    fn format_value(self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.nm_mtime_ns, self.nm_nlink, self.store_mtime_ns, self.store_nlink
        )
    }

    fn parse_value(raw: &str) -> Option<Self> {
        let mut parts = raw.split(':');
        let nm_mtime_ns = parts.next()?.parse().ok()?;
        let nm_nlink = parts.next()?.parse().ok()?;
        let store_mtime_ns = parts.next()?.parse().ok()?;
        let store_nlink = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            nm_mtime_ns,
            nm_nlink,
            store_mtime_ns,
            store_nlink,
        })
    }
}

fn probe_real_dir_stamp(path: &Path) -> Option<(u64, u64, std::time::SystemTime)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_dir() || lpm_common::is_symlink_or_junction(&meta) {
        return None;
    }
    let modified = meta.modified().ok()?;
    let mtime_ns = modified
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|dur| dur.as_nanos() as u64)?;
    #[cfg(unix)]
    let nlink = {
        use std::os::unix::fs::MetadataExt as _;
        meta.nlink()
    };
    #[cfg(not(unix))]
    let nlink = 0u64;
    Some((mtime_ns, nlink, modified))
}

fn dir_mtime_ns_and_nlink(path: &Path) -> Option<(u64, u64)> {
    probe_real_dir_stamp(path).map(|(mtime_ns, nlink, _)| (mtime_ns, nlink))
}

fn capture_install_dir_stamp(nm: &Path, store_dir: Option<&Path>) -> Option<InstallDirStamp> {
    let (nm_mtime_ns, nm_nlink) = dir_mtime_ns_and_nlink(nm)?;
    let (store_mtime_ns, store_nlink) =
        store_dir.and_then(dir_mtime_ns_and_nlink).unwrap_or((0, 0));
    Some(InstallDirStamp {
        nm_mtime_ns,
        nm_nlink,
        store_mtime_ns,
        store_nlink,
    })
}

fn parse_install_dir_stamp(install_hash: &str) -> Option<InstallDirStamp> {
    install_hash
        .lines()
        .find_map(|line| line.strip_prefix("d:"))
        .and_then(InstallDirStamp::parse_value)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnershipManifestStamp {
    pub(crate) size: u64,
    pub(crate) mtime_ns: u64,
    pub(crate) digest: String,
}

impl OwnershipManifestStamp {
    fn format_value(&self) -> String {
        format!("{}:{}:{}", self.size, self.mtime_ns, self.digest)
    }

    fn parse_value(raw: &str) -> Option<Self> {
        let mut parts = raw.splitn(3, ':');
        let size: u64 = parts.next()?.parse().ok()?;
        let mtime_ns: u64 = parts.next()?.parse().ok()?;
        let digest = parts.next()?;
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(Self {
            size,
            mtime_ns,
            digest: digest.to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ManifestStampCheck {
    /// `(size, mtime_ns)` matched the recorded stamp without reading the file.
    Unchanged,
    /// `(size, mtime_ns)` changed (for example, `cp -R` or whole-second tar/Docker
    /// mtimes), but the SHA-256 content digest still matches the recorded stamp.
    MetadataOnlyDrift(OwnershipManifestStamp),
    /// Content digest differs or the manifest is missing/unreadable/non-regular.
    TamperedOrMissing,
}

/// Probe the project's ownership manifest in a single `symlink_metadata` call
/// (checking the expected layout's manifest first). Returns
/// `(Some((path, size, mtime_ns)), true)` for a regular non-symlink file,
/// `(None, true)` if the path exists as a symlink/non-regular file, or
/// `(None, false)` if absent.
pub(crate) fn probe_ownership_manifest_meta(
    project_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
) -> (Option<(std::path::PathBuf, u64, u64)>, bool) {
    let hoisted = lpm_linker::v2::hoisted_v2_manifest_path(project_dir);
    let virtual_manifest = lpm_linker::v2::project_manifest_path(project_dir);
    let candidates = if linker_mode == lpm_linker::LinkerMode::Hoisted {
        [hoisted, virtual_manifest]
    } else {
        [virtual_manifest, hoisted]
    };
    for path in candidates {
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if !meta.is_file() || lpm_common::is_symlink_or_junction(&meta) {
                return (None, true);
            }
            let info = mtime_ns_from_metadata(&meta).map(|mtime_ns| (path, meta.len(), mtime_ns));
            return (info, true);
        }
    }
    (None, false)
}

fn read_and_hash_ownership_manifest_nofollow(path: &Path) -> Option<OwnershipManifestStamp> {
    let mut file = lpm_common::open_nofollow(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || lpm_common::is_symlink_or_junction(&meta) {
        return None;
    }
    let max_bytes = lpm_linker::v2::HOISTED_MANIFEST_MAX_BYTES;
    let size = meta.len();
    if size > max_bytes {
        return None;
    }
    let mtime_ns = mtime_ns_from_metadata(&meta)?;
    let bytes = lpm_common::read_opened_file_capped(&mut file, path, max_bytes, size).ok()?;
    if bytes.len() as u64 != size {
        return None;
    }
    let digest = Sha256::digest(&bytes);
    Some(OwnershipManifestStamp {
        size,
        mtime_ns,
        digest: hex::encode(digest),
    })
}

pub(crate) fn capture_ownership_manifest_stamp(
    project_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
) -> Option<OwnershipManifestStamp> {
    let (path, _, _) = probe_ownership_manifest_meta(project_dir, linker_mode).0?;
    read_and_hash_ownership_manifest_nofollow(&path)
}

/// Compare the live ownership manifest against `recorded`.
///
/// Fast path performs a single `symlink_metadata` call and returns
/// [`ManifestStampCheck::Unchanged`] with zero extra file reads when
/// `(size, mtime_ns)` matches. On metadata drift, opens and hashes the
/// manifest file via a single nofollow descriptor so `(size, mtime_ns, digest)`
/// are consistent, distinguishing harmless copy/tar mtime changes
/// (`MetadataOnlyDrift`) from tampering (`TamperedOrMissing`).
pub(crate) fn check_ownership_manifest_stamp(
    project_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
    recorded: &OwnershipManifestStamp,
) -> ManifestStampCheck {
    let (Some((path, size, mtime_ns)), true) =
        probe_ownership_manifest_meta(project_dir, linker_mode)
    else {
        return ManifestStampCheck::TamperedOrMissing;
    };
    if size == recorded.size && mtime_ns == recorded.mtime_ns {
        return ManifestStampCheck::Unchanged;
    }
    match read_and_hash_ownership_manifest_nofollow(&path) {
        Some(refreshed) if refreshed.digest == recorded.digest => {
            ManifestStampCheck::MetadataOnlyDrift(refreshed)
        }
        _ => ManifestStampCheck::TamperedOrMissing,
    }
}

fn parse_ownership_manifest_stamp(install_hash: &str) -> Option<OwnershipManifestStamp> {
    install_hash
        .lines()
        .find_map(|line| line.strip_prefix("om:"))
        .and_then(OwnershipManifestStamp::parse_value)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InstallSubdirStamp {
    digest: u64,
    rels: Vec<String>,
}

impl InstallSubdirStamp {
    fn format_value(&self) -> String {
        format!("{:016x}:{}", self.digest, self.rels.join(","))
    }

    fn parse_value(raw: &str) -> Option<Self> {
        let (digest_hex, rels_raw) = raw.split_once(':')?;
        if rels_raw.is_empty() {
            return None;
        }
        let digest = u64::from_str_radix(digest_hex, 16).ok()?;
        let mut rels = Vec::new();
        for seg in rels_raw.split(',') {
            if !is_safe_watched_nm_subdir(seg) {
                return None;
            }
            rels.push(seg.to_string());
        }
        if rels.is_empty() {
            return None;
        }
        Some(Self { digest, rels })
    }
}

pub(crate) fn is_safe_watched_nm_subdir(rel: &str) -> bool {
    if rel.is_empty()
        || rel.contains(',')
        || rel.contains(':')
        || rel.contains('\n')
        || rel.contains('\r')
        || rel.contains('\\')
    {
        return false;
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return false;
    }
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            std::path::Component::Normal(_) => has_normal = true,
            _ => return false,
        }
    }
    has_normal
}

fn is_real_dir_nofollow(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta))
}

/// Collect the compact set of `node_modules` subdirectories whose mtime/nlink
/// must be watched to catch deletions of scoped packages (`@scope/pkg`),
/// `.bin/` shims, nested hoisted packages (`a/node_modules/b`), and scoped
/// `workspace:` links without scanning all top-level entries on warm runs.
pub(crate) fn collect_watched_nm_subdirs(
    project_dir: &Path,
    nm: &Path,
    pkg_content: Option<&str>,
) -> Vec<String> {
    let mut watched = std::collections::BTreeSet::new();
    if is_real_dir_nofollow(&nm.join(".bin")) {
        watched.insert(".bin".to_string());
    }
    if let Some(hoisted) = lpm_linker::v2::HoistedV2Manifest::read_from(project_dir) {
        for entry in &hoisted.entries {
            if let Some((parent, _)) = entry.rel_path.rsplit_once('/')
                && is_safe_watched_nm_subdir(parent)
            {
                watched.insert(parent.to_string());
            }
        }
    } else if let Some(manifest) = lpm_linker::v2::ProjectOwnershipManifest::read_from(project_dir)
    {
        for entry in &manifest.root_entries {
            if let Some((scope, _)) = entry.split_once('/')
                && is_safe_watched_nm_subdir(scope)
            {
                watched.insert(scope.to_string());
            }
        }
    }
    let owned_pkg;
    let manifest_text = match pkg_content {
        Some(text) => Some(text),
        None => {
            owned_pkg = lpm_common::read_text_file_capped(
                &project_dir.join("package.json"),
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            )
            .ok();
            owned_pkg.as_deref()
        }
    };
    if let Some(text) = manifest_text
        && text.contains('@')
        && let Ok(pkg) =
            serde_json::from_str::<lpm_workspace::PackageJson>(lpm_common::strip_utf8_bom_str(text))
    {
        for name in pkg
            .dependencies
            .keys()
            .chain(pkg.dev_dependencies.keys())
            .chain(pkg.optional_dependencies.keys())
        {
            if let Some((scope, _)) = name.split_once('/')
                && scope.starts_with('@')
                && is_safe_watched_nm_subdir(scope)
                && is_real_dir_nofollow(&nm.join(scope))
            {
                watched.insert(scope.to_string());
            }
        }
    }
    watched
        .into_iter()
        .filter(|rel| {
            let mut path = nm.to_path_buf();
            for seg in rel.split('/') {
                path.push(seg);
            }
            is_real_dir_nofollow(&path)
        })
        .collect()
}

fn compute_nm_subdir_digest_and_max_mtime(nm: &Path, rels: &[String]) -> Option<(u64, u64)> {
    // 64-bit FNV-1a over `(rel, mtime_ns, nlink)` — O(scopes) stat calls, zero allocation.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut max_mtime_ns: u64 = 0;
    for rel in rels {
        if !is_safe_watched_nm_subdir(rel) {
            return None;
        }
        let mut path = nm.to_path_buf();
        for seg in rel.split('/') {
            path.push(seg);
        }
        let (mtime_ns, nlink) = dir_mtime_ns_and_nlink(&path)?;
        max_mtime_ns = max_mtime_ns.max(mtime_ns);
        for b in rel.as_bytes() {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
        for b in mtime_ns.to_le_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        for b in nlink.to_le_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    Some((hash, max_mtime_ns))
}

fn capture_install_subdir_stamp_with_max_mtime(
    project_dir: &Path,
    nm: &Path,
    pkg_content: Option<&str>,
) -> Option<(InstallSubdirStamp, u64)> {
    let rels = collect_watched_nm_subdirs(project_dir, nm, pkg_content);
    if rels.is_empty() {
        return None;
    }
    let (digest, max_mtime_ns) = compute_nm_subdir_digest_and_max_mtime(nm, &rels)?;
    Some((InstallSubdirStamp { digest, rels }, max_mtime_ns))
}

fn capture_install_subdir_stamp(
    project_dir: &Path,
    nm: &Path,
    pkg_content: Option<&str>,
) -> Option<InstallSubdirStamp> {
    capture_install_subdir_stamp_with_max_mtime(project_dir, nm, pkg_content)
        .map(|(stamp, _)| stamp)
}

fn parse_install_subdir_stamp(install_hash: &str) -> Option<InstallSubdirStamp> {
    install_hash
        .lines()
        .find_map(|line| line.strip_prefix("sd:"))
        .and_then(InstallSubdirStamp::parse_value)
}

/// Returns `(changed, max_mtime_ns)` for a recorded `sd:` subdir stamp.
fn verify_install_subdir_stamp(
    nm: &Path,
    recorded: Option<&InstallSubdirStamp>,
) -> (bool, Option<u64>) {
    let Some(rec) = recorded else {
        return (false, None);
    };
    match compute_nm_subdir_digest_and_max_mtime(nm, &rec.rels) {
        Some((digest, max_mtime_ns)) => (digest != rec.digest, Some(max_mtime_ns)),
        None => (true, None),
    }
}

/// Whether a project that links into the global store still has the hidden
/// fallback it was linked with. A workspace's is at the root, which other
/// commands may have removed or taken over.
fn global_fallback_in_place(
    project_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
    strict_hoist: bool,
) -> bool {
    if linker_mode != lpm_linker::LinkerMode::Linked || strict_hoist {
        return true;
    }
    let holds_packages = lpm_linker::v2::ProjectOwnershipManifest::read_from(project_dir)
        .is_some_and(|manifest| !manifest.store_keys.is_empty());
    !holds_packages
        || crate::linker_config::workspace_global_fallback_root(
            project_dir,
            linker_mode,
            lpm_linker::VirtualStoreMode::Global,
            strict_hoist,
        )
        .unwrap_or_else(|| lpm_linker::v2::project_virtual_store_root(project_dir))
        .join(lpm_linker::v2::PROJECT_HIDDEN_NODE_MODULES)
        .is_dir()
}

/// The folder of the global store that holds its link entries.
pub(crate) fn global_links_root(
    store_version: lpm_store::StoreVersion,
) -> Option<std::path::PathBuf> {
    let lpm_root = lpm_common::LpmRoot::from_env().ok()?;
    Some(
        lpm_store::v2::StoreV2Paths::from_lpm_root_for_version(&lpm_root, store_version)
            .links_root(),
    )
}

fn tracked_virtual_store_dir(
    project_dir: &Path,
    install_hash: &str,
    linker_mode: lpm_linker::LinkerMode,
    store_version: lpm_store::StoreVersion,
) -> Option<std::path::PathBuf> {
    if !store_version.uses_virtual_store() || linker_mode == lpm_linker::LinkerMode::Hoisted {
        return None;
    }
    let local_store = lpm_linker::v2::project_virtual_store_root(project_dir);
    if let Some(vs_line) = install_hash
        .lines()
        .find_map(|line| line.strip_prefix("vs:"))
        && let Some((rel, _id)) = vs_line.rsplit_once(':')
    {
        if rel == "flat" {
            return None;
        }
        if rel == "global" {
            return global_links_root(store_version).filter(|links| links.is_dir());
        }
        if rel.is_empty() || rel == "." {
            return local_store.is_dir().then_some(local_store);
        }
        let resolved = lpm_common::lexically_clean(&local_store.join(rel));
        return resolved.is_dir().then_some(resolved);
    }
    local_store.is_dir().then_some(local_store)
}

pub fn project_has_ownership_manifest(project_dir: &Path) -> bool {
    lpm_linker::v2::project_manifest_path(project_dir)
        .symlink_metadata()
        .is_ok()
        || lpm_linker::v2::hoisted_v2_manifest_path(project_dir)
            .symlink_metadata()
            .is_ok()
}

/// Run `f` while holding the exclusive project (or owning workspace-root)
/// install lock, avoiding self-contention when the current async task already
/// holds that exact lock via
/// [`crate::install::workspace_lockfile::with_project_install_lock`].
fn with_project_install_lock_if_uncontended<R>(
    project_dir: &Path,
    f: impl FnOnce() -> R,
) -> Option<R> {
    let lock_root = crate::install::workspace_lockfile::resolve_install_lock_root(project_dir)?;
    if crate::install::workspace_lockfile::current_task_holds_exact_install_lock(&lock_root) {
        return Some(f());
    }
    let lock_path = lpm_common::project_install_lock(&lock_root);
    let Ok(Some(_install_lock)) = lpm_common::try_acquire_exclusive_lock(lock_path) else {
        return None;
    };
    Some(f())
}

fn update_install_hash_stamps(
    project_dir: &Path,
    expected_content: &str,
    new_dir_stamp: InstallDirStamp,
    new_manifest_stamp: Option<&OwnershipManifestStamp>,
    new_subdir_stamp: Option<&InstallSubdirStamp>,
    expected_meta: &std::fs::Metadata,
) {
    let _ = with_project_install_lock_if_uncontended(project_dir, || {
        update_install_hash_stamps_locked(
            project_dir,
            expected_content,
            new_dir_stamp,
            new_manifest_stamp,
            new_subdir_stamp,
            expected_meta,
        );
    });
}

fn update_install_hash_stamps_locked(
    project_dir: &Path,
    expected_content: &str,
    new_dir_stamp: InstallDirStamp,
    new_manifest_stamp: Option<&OwnershipManifestStamp>,
    new_subdir_stamp: Option<&InstallSubdirStamp>,
    expected_meta: &std::fs::Metadata,
) {
    let hash_file = project_dir.join(".lpm").join("install-hash");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let Ok(current_meta) = std::fs::symlink_metadata(&hash_file) else {
            return;
        };
        if !current_meta.is_file()
            || lpm_common::is_symlink_or_junction(&current_meta)
            || current_meta.dev() != expected_meta.dev()
            || current_meta.ino() != expected_meta.ino()
        {
            return;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = expected_meta;
        let Ok(current_meta) = std::fs::symlink_metadata(&hash_file) else {
            return;
        };
        if !current_meta.is_file() || lpm_common::is_symlink_or_junction(&current_meta) {
            return;
        }
    }

    let Ok((current_content, _)) =
        read_text_regular_file_capped_with_stamp(&hash_file, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
    else {
        return;
    };
    if current_content != expected_content {
        return;
    }

    let mut updated = String::with_capacity(current_content.len() + 96);
    let mut replaced_d = false;
    let mut replaced_om = false;
    let mut replaced_sd = false;
    for line in current_content.lines() {
        if line.starts_with("d:") {
            if !replaced_d {
                updated.push_str("d:");
                updated.push_str(&new_dir_stamp.format_value());
                updated.push('\n');
                replaced_d = true;
            }
        } else if line.starts_with("om:") {
            if !replaced_om {
                if let Some(om) = new_manifest_stamp {
                    updated.push_str("om:");
                    updated.push_str(&om.format_value());
                    updated.push('\n');
                }
                replaced_om = true;
            }
        } else if line.starts_with("sd:") {
            if !replaced_sd {
                if let Some(sd) = new_subdir_stamp {
                    updated.push_str("sd:");
                    updated.push_str(&sd.format_value());
                    updated.push('\n');
                }
                replaced_sd = true;
            }
        } else {
            updated.push_str(line);
            updated.push('\n');
        }
    }
    if !replaced_d {
        updated.push_str("d:");
        updated.push_str(&new_dir_stamp.format_value());
        updated.push('\n');
    }
    if !replaced_om && let Some(om) = new_manifest_stamp {
        updated.push_str("om:");
        updated.push_str(&om.format_value());
        updated.push('\n');
    }
    if !replaced_sd && let Some(sd) = new_subdir_stamp {
        updated.push_str("sd:");
        updated.push_str(&sd.format_value());
        updated.push('\n');
    }
    let _ = write_state_file_owner_only(&hash_file, updated.as_bytes());
}

pub fn patched_dependencies_fingerprint_for_map(
    project_dir: &Path,
    patches: &std::collections::HashMap<String, lpm_workspace::PatchedDependencyEntry>,
) -> Option<String> {
    if patches.is_empty() {
        return None;
    }
    let mut keys: Vec<&str> = patches.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-patched-dependencies-v1\0");
    for key in keys {
        let entry = &patches[key];
        let sha256 = crate::patch_fs::patch_artifact_sha256(project_dir, &entry.path).ok()?;
        hasher.update(key.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.path.as_bytes());
        hasher.update(b"\0");
        if let Some(orig) = entry.original_integrity.as_deref() {
            hasher.update(orig.as_bytes());
        }
        hasher.update(b"\0");
        hasher.update(sha256.as_bytes());
        hasher.update(b"\x01");
    }
    Some(hex::encode(hasher.finalize()))
}

fn hash_patched_dependencies_with_base(
    entries: &[(
        String,
        std::path::PathBuf,
        lpm_workspace::PatchedDependencyEntry,
    )],
) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    let mut sorted: Vec<&(
        String,
        std::path::PathBuf,
        lpm_workspace::PatchedDependencyEntry,
    )> = entries.iter().collect();
    sorted.sort_unstable_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-patched-dependencies-v1\0");
    for (key, base_dir, entry) in sorted {
        let sha256 = crate::patch_fs::patch_artifact_sha256(base_dir, &entry.path).ok()?;
        hasher.update(key.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.path.as_bytes());
        hasher.update(b"\0");
        if let Some(orig) = entry.original_integrity.as_deref() {
            hasher.update(orig.as_bytes());
        }
        hasher.update(b"\0");
        hasher.update(sha256.as_bytes());
        hasher.update(b"\x01");
    }
    Some(hex::encode(hasher.finalize()))
}

enum EffectivePatchedDeps {
    None,
    InvalidManifest,
    Entries(
        Vec<(
            String,
            std::path::PathBuf,
            lpm_workspace::PatchedDependencyEntry,
        )>,
    ),
}

fn effective_patched_dependencies_with_base(
    project_dir: &Path,
    pkg_content: &str,
) -> EffectivePatchedDeps {
    let root_patches_source =
        crate::workspace_discovery_cache::find_declared_member_workspace_with_root_patches(
            project_dir,
        );

    let has_own_hint = pkg_content.contains("\"patchedDependencies\"");
    if root_patches_source.is_none() && !has_own_hint {
        return EffectivePatchedDeps::None;
    }

    let own_patches = if has_own_hint {
        let Ok(pkg) = serde_json::from_str::<lpm_workspace::PackageJson>(
            lpm_common::strip_utf8_bom_str(pkg_content),
        ) else {
            return EffectivePatchedDeps::InvalidManifest;
        };
        pkg.lpm
            .map(|lpm| lpm.patched_dependencies)
            .unwrap_or_default()
    } else {
        std::collections::HashMap::new()
    };

    let mut merged: std::collections::HashMap<
        String,
        (std::path::PathBuf, lpm_workspace::PatchedDependencyEntry),
    > = std::collections::HashMap::new();
    if let Some(root_source) = root_patches_source.as_ref() {
        let root_dir = root_source.root_dir();
        for (key, entry) in root_source.root_patches() {
            merged.insert(key.clone(), (root_dir.to_path_buf(), entry.clone()));
        }
    }
    for (key, entry) in own_patches {
        merged.insert(key, (project_dir.to_path_buf(), entry));
    }
    if merged.is_empty() {
        return EffectivePatchedDeps::None;
    }
    EffectivePatchedDeps::Entries(
        merged
            .into_iter()
            .map(|(k, (dir, entry))| (k, dir, entry))
            .collect(),
    )
}

fn patched_dependencies_fingerprint(project_dir: &Path, pkg_content: &str) -> Option<String> {
    match effective_patched_dependencies_with_base(project_dir, pkg_content) {
        EffectivePatchedDeps::Entries(entries) => hash_patched_dependencies_with_base(&entries),
        EffectivePatchedDeps::None | EffectivePatchedDeps::InvalidManifest => None,
    }
}

/// Check whether `recorded_patch_fingerprint` matches the effective (member +
/// inherited workspace root) patch files for `project_dir`.
pub fn effective_patched_dependencies_match(
    project_dir: &Path,
    pkg_content: &str,
    recorded_patch_fingerprint: Option<&str>,
) -> bool {
    match effective_patched_dependencies_with_base(project_dir, pkg_content) {
        EffectivePatchedDeps::None => recorded_patch_fingerprint.is_none(),
        EffectivePatchedDeps::InvalidManifest => false,
        EffectivePatchedDeps::Entries(entries) => {
            let Some(expected) = recorded_patch_fingerprint else {
                return false;
            };
            hash_patched_dependencies_with_base(&entries).as_deref() == Some(expected)
        }
    }
}

pub(crate) fn patched_dependencies_current_for_map(
    install_hash: &str,
    project_dir: &Path,
    patches: Option<&std::collections::HashMap<String, lpm_workspace::PatchedDependencyEntry>>,
) -> bool {
    let recorded = install_hash
        .lines()
        .find_map(|line| line.strip_prefix("pf:"));
    let Some(patches) = patches.filter(|map| !map.is_empty()) else {
        return recorded.is_none();
    };
    let Some(expected) = recorded else {
        return false;
    };
    patched_dependencies_fingerprint_for_map(project_dir, patches).as_deref() == Some(expected)
}

fn patched_dependencies_current(install_hash: &str, project_dir: &Path, pkg_content: &str) -> bool {
    let recorded = install_hash
        .lines()
        .find_map(|line| line.strip_prefix("pf:"));
    match effective_patched_dependencies_with_base(project_dir, pkg_content) {
        EffectivePatchedDeps::None => recorded.is_none(),
        EffectivePatchedDeps::InvalidManifest => false,
        EffectivePatchedDeps::Entries(entries) => {
            let Some(expected) = recorded else {
                return false;
            };
            hash_patched_dependencies_with_base(&entries).as_deref() == Some(expected)
        }
    }
}

fn blocked_package_matches_trusted_scope(package_name: &str, scopes: &[String]) -> bool {
    for pattern in scopes {
        if let Some(prefix) = pattern.strip_suffix("/*") {
            if let Some(rest) = package_name.strip_prefix(prefix)
                && let Some(after_sep) = rest.strip_prefix('/')
                && !after_sep.is_empty()
            {
                return true;
            }
        } else if pattern == package_name {
            return true;
        }
    }
    false
}

fn blocked_package_is_trusted_under_deny_auto_build(
    bp: &crate::build_state::BlockedPackage,
    trusted_deps: &lpm_workspace::TrustedDependencies,
    trusted_scopes: &[String],
) -> bool {
    let strict_trusted = matches!(
        trusted_deps.matches_strict(
            &bp.name,
            &bp.version,
            bp.integrity.as_deref(),
            bp.script_hash.as_deref(),
        ),
        lpm_security::TrustMatch::Strict | lpm_security::TrustMatch::LegacyNameOnly
    );
    strict_trusted || blocked_package_matches_trusted_scope(&bp.name, trusted_scopes)
}

/// O(1) check (when no scripts are pending or policy is default-deny without
/// auto-build) for whether THIS run's effective lifecycle script policy would
/// actually build or triage at least one pending blocked package in
/// `<project_dir>/.lpm/build-state.json`.
pub(crate) fn has_actionable_pending_blocked_scripts(
    project_dir: &Path,
    package: Option<&lpm_workspace::PackageJson>,
    script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    script_policy_cfg: &crate::script_policy_config::ScriptPolicyConfig,
    auto_build_flag: bool,
    global: &lpm_cli_config::GlobalConfig,
) -> bool {
    if script_policy_cfg.deny_all {
        return false;
    }
    let effective_policy = crate::script_policy_config::resolve_script_policy_raw_with_global(
        script_policy_override,
        script_policy_cfg,
        global,
    )
    .effective;
    let effective_auto_build = auto_build_flag
        || script_policy_cfg.auto_build
        || global.get_bool("autoBuild").unwrap_or(false);
    if !effective_auto_build && effective_policy == crate::script_policy_config::ScriptPolicy::Deny
    {
        return false;
    }
    let path = crate::build_state::build_state_path(project_dir);
    match std::fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
        Ok(_) => {}
    }
    let Some(state) = crate::build_state::read_build_state(project_dir) else {
        return true;
    };
    let legacy_without_trusted_inventory =
        state.state_version < crate::build_state::BUILD_STATE_VERSION;
    if state.blocked_packages.is_empty()
        && state.pending_trusted_packages.is_empty()
        && !legacy_without_trusted_inventory
    {
        return false;
    }
    if effective_policy == crate::script_policy_config::ScriptPolicy::Allow {
        return true;
    }
    let force_security_floor = global.get_bool("force-security-floor").unwrap_or(false);
    if force_security_floor {
        return false;
    }
    let workspace_policy = crate::install::security_policy_with_workspace_denials(project_dir);
    let has_pending_trusted = state
        .pending_trusted_packages
        .iter()
        .any(|pkg| !workspace_policy.is_build_denied(&pkg.name, &pkg.version));
    match effective_policy {
        crate::script_policy_config::ScriptPolicy::Allow => true,
        crate::script_policy_config::ScriptPolicy::Triage => {
            legacy_without_trusted_inventory
                || has_pending_trusted
                || state
                    .blocked_packages
                    .iter()
                    .any(|bp| !workspace_policy.is_build_denied(&bp.name, &bp.version))
        }
        crate::script_policy_config::ScriptPolicy::Deny => {
            if has_pending_trusted {
                return true;
            }
            let owned_pkg;
            let effective_pkg = match package {
                Some(pkg) => Some(pkg),
                None => {
                    owned_pkg =
                        lpm_workspace::read_package_json(&project_dir.join("package.json")).ok();
                    owned_pkg.as_ref()
                }
            };
            let empty_trusted = lpm_workspace::TrustedDependencies::Legacy(Vec::new());
            let trusted_deps = effective_pkg
                .and_then(|pkg| pkg.lpm.as_ref())
                .map_or(&empty_trusted, |lpm| &lpm.trusted_dependencies);
            if legacy_without_trusted_inventory {
                let has_trust_rules = match trusted_deps {
                    lpm_workspace::TrustedDependencies::Legacy(list) => !list.is_empty(),
                    lpm_workspace::TrustedDependencies::Rich(map) => !map.is_empty(),
                } || !script_policy_cfg.trusted_scopes.is_empty();
                if has_trust_rules {
                    return true;
                }
            }
            state.blocked_packages.iter().any(|bp| {
                !workspace_policy.is_build_denied(&bp.name, &bp.version)
                    && blocked_package_is_trusted_under_deny_auto_build(
                        bp,
                        trusted_deps,
                        &script_policy_cfg.trusted_scopes,
                    )
            })
        }
    }
}

/// Resolve effective `audit-after-install` from CLI suppression, env, and
/// global config (`--no-audit-after-install` > `LPM_AUDIT_AFTER_INSTALL` >
/// `~/.lpm/config.toml > audit-after-install`).
pub(crate) fn effective_audit_after_install(
    no_audit_after_install: bool,
    global: &lpm_cli_config::GlobalConfig,
) -> bool {
    if no_audit_after_install {
        return false;
    }
    if let Ok(env_val) = std::env::var("LPM_AUDIT_AFTER_INSTALL") {
        lpm_cli_config::parse_env_bool(&env_val)
            .unwrap_or_else(|| global.get_bool("audit-after-install").unwrap_or(false))
    } else {
        global.get_bool("audit-after-install").unwrap_or(false)
    }
}

/// Clean up a stale legacy project self-link on an up-to-date install hit.
///
/// Acquires the project (or workspace-root) install lock unless the current
/// task already holds it before mutating `node_modules/`, `.manifest.json`,
/// or `.lpm/install-hash` so concurrent installs cannot race.
pub(crate) fn cleanup_stale_self_link_on_up_to_date(
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
) {
    let Some(self_name) = package.name.as_deref() else {
        return;
    };
    let is_declared = package.dependencies.contains_key(self_name)
        || package.dev_dependencies.contains_key(self_name)
        || package.optional_dependencies.contains_key(self_name)
        || package.peer_dependencies.contains_key(self_name);
    if is_declared {
        return;
    }
    let _ = with_project_install_lock_if_uncontended(project_dir, || {
        let Ok(true) = lpm_linker::cleanup_stale_self_link(project_dir, Some(self_name), false)
        else {
            return;
        };

        if let Some(mut manifest) = lpm_linker::v2::ProjectOwnershipManifest::read_from(project_dir)
            && manifest.root_entries.remove(self_name)
        {
            let _ = manifest.write_atomic(project_dir);
        }

        let hash_file = project_dir.join(".lpm").join("install-hash");
        let nm = project_dir.join("node_modules");
        if let (Ok(nm_mtime), Ok(hash_lmeta)) = (
            std::fs::metadata(&nm).and_then(|m| m.modified()),
            std::fs::symlink_metadata(&hash_file),
        ) && hash_lmeta.is_file()
            && !lpm_common::is_symlink_or_junction(&hash_lmeta)
            && nm_mtime <= std::time::SystemTime::now()
        {
            if let Ok(existing) =
                lpm_common::read_text_file_capped(&hash_file, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
                && parse_install_dir_stamp(&existing).is_some()
            {
                let linker_mode = existing
                    .lines()
                    .find_map(|line| line.strip_prefix("l:"))
                    .and_then(|raw| lpm_linker::LinkerMode::parse_str(raw).ok())
                    .unwrap_or(lpm_linker::LinkerMode::Linked);
                let tracked = tracked_virtual_store_dir(
                    project_dir,
                    &existing,
                    linker_mode,
                    lpm_store::StoreVersion::from_env(),
                );
                if let Some(cur) = capture_install_dir_stamp(&nm, tracked.as_deref()) {
                    let manifest_stamp = capture_ownership_manifest_stamp(project_dir, linker_mode);
                    let subdir_stamp = capture_install_subdir_stamp(project_dir, &nm, None);
                    update_install_hash_stamps_locked(
                        project_dir,
                        &existing,
                        cur,
                        manifest_stamp.as_ref(),
                        subdir_stamp.as_ref(),
                        &hash_lmeta,
                    );
                    return;
                }
            }
            restamp_install_hash_mtime(&hash_file, nm_mtime, &hash_lmeta);
        }
    });
}

/// Layout epoch recorded as `y:<epoch>` in `.lpm/install-hash`.
/// Invalidates legacy `l:hoisted` records (which predated real flat hoisting)
/// on both the O(1) mtime fast lane and the cryptographic slow path.
pub const INSTALL_LAYOUT_EPOCH: &str = "1";

fn layout_epoch_current(install_hash: &str) -> bool {
    install_hash
        .lines()
        .find_map(|line| line.strip_prefix("y:"))
        .is_some_and(|epoch| epoch == INSTALL_LAYOUT_EPOCH)
}

fn strict_hoist_and_virtual_store_current(
    install_hash: &str,
    project_dir: &Path,
    manifest: &str,
    linker_mode: lpm_linker::LinkerMode,
) -> bool {
    let Some(recorded_hoist) = install_hash
        .lines()
        .find_map(|line| line.strip_prefix("h:"))
    else {
        return false;
    };
    if linker_mode == lpm_linker::LinkerMode::Hoisted {
        if recorded_hoist != "flat" {
            return false;
        }
        let Some(recorded_vs) = install_hash
            .lines()
            .find_map(|line| line.strip_prefix("vs:flat:"))
        else {
            return false;
        };
        let current_id = lpm_linker::v2::read_hoisted_v2_generation_id(project_dir);
        return match current_id.as_deref() {
            Some(id) => recorded_vs == id,
            None => recorded_vs == "none",
        };
    }
    let global = lpm_cli_config::GlobalConfig::load();
    let member_strict = crate::linker_config::resolve_effective_strict_hoist_for_linker_from_bytes(
        linker_mode,
        crate::linker_config::current_strict_hoist_override(),
        manifest,
        &global,
        project_dir,
    );
    let expected_hoist = if member_strict { "strict" } else { "fallback" };
    if recorded_hoist != expected_hoist {
        return false;
    }
    virtual_store_current_for_project_with_linker_and_strict(
        install_hash,
        project_dir,
        linker_mode,
        member_strict,
        manifest,
        &global,
    )
}

fn package_import_method_current_with_resolved(
    install_hash: &str,
    project_dir: &Path,
    resolved: Option<lpm_common::PackageImportMethod>,
) -> bool {
    let current = match resolved {
        Some(method) => method,
        None => {
            let Ok(global) = lpm_cli_config::GlobalConfig::load_checked() else {
                return false;
            };
            let Ok(method) = crate::linker_config::resolve_effective_package_import_method(
                project_dir,
                &global,
                None,
            ) else {
                return false;
            };
            method
        }
    };
    match install_hash
        .lines()
        .find_map(|line| line.strip_prefix("im:"))
    {
        Some(recorded) => recorded == current.as_str(),
        None => current == lpm_common::PackageImportMethod::Auto,
    }
}

#[cfg(test)]
fn package_import_method_current(install_hash: &str, project_dir: &Path) -> bool {
    package_import_method_current_with_resolved(install_hash, project_dir, None)
}

fn current_virtual_store_signature_with_strict(
    project_dir: &Path,
    member_strict: bool,
    cfg: &lpm_cli_config::GlobalConfig,
) -> (String, Option<String>) {
    let local_store = lpm_linker::v2::project_virtual_store_root(project_dir);
    let (mut store_root, is_shared) = lpm_linker::v2::resolve_virtual_store_root(project_dir);
    if is_shared
        && crate::linker_config::member_strict_hoist_differs_from_workspace_root(
            project_dir,
            member_strict,
            cfg,
        )
    {
        store_root = local_store.clone();
    }
    let rel = pathdiff::diff_paths(&store_root, &local_store).map_or_else(
        || ".".to_string(),
        |p| {
            let s = p.to_string_lossy().replace('\\', "/");
            if s.is_empty() { ".".to_string() } else { s }
        },
    );
    let store_id = lpm_linker::v2::read_virtual_store_id(&store_root);
    (rel, store_id)
}

fn current_virtual_store_signature_with_linker_and_strict(
    project_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
    member_strict: bool,
    pkg_content: &str,
    cfg: &lpm_cli_config::GlobalConfig,
) -> Option<(String, Option<String>)> {
    if linker_mode == lpm_linker::LinkerMode::Hoisted {
        return Some((
            "flat".to_string(),
            lpm_linker::v2::read_hoisted_v2_generation_id(project_dir),
        ));
    }
    let virtual_store_mode =
        crate::linker_config::resolve_effective_virtual_store_for_linker_from_bytes(
            linker_mode,
            crate::linker_config::current_virtual_store_override(),
            pkg_content,
            cfg,
            project_dir,
        )
        .ok()?;
    if virtual_store_mode == lpm_linker::VirtualStoreMode::Global {
        let store_version = lpm_store::StoreVersion::from_env();
        let lpm_root = lpm_common::LpmRoot::from_env().ok()?;
        let links_root =
            lpm_store::v2::StoreV2Paths::from_lpm_root_for_version(&lpm_root, store_version)
                .links_root();
        // Bundlers find the store through `.modules.yaml`, so a project without
        // it isn't current, however recent its links are.
        let id = (links_root
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
            && lpm_common::modules_yaml::lpm_modules_yaml_names_store(
                &project_dir.join("node_modules"),
                &links_root,
            )
            && global_fallback_in_place(project_dir, linker_mode, member_strict))
        .then(|| store_version.to_string());
        return Some(("global".to_string(), id));
    }
    Some(current_virtual_store_signature_with_strict(
        project_dir,
        member_strict,
        cfg,
    ))
}

fn virtual_store_current_for_project_with_linker_and_strict(
    install_hash: &str,
    project_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
    member_strict: bool,
    pkg_content: &str,
    cfg: &lpm_cli_config::GlobalConfig,
) -> bool {
    let Some(recorded) = install_hash
        .lines()
        .find_map(|line| line.strip_prefix("vs:"))
    else {
        return false;
    };
    let Some((recorded_rel, recorded_id)) = recorded.rsplit_once(':') else {
        return false;
    };
    let Some((current_rel, current_id)) = current_virtual_store_signature_with_linker_and_strict(
        project_dir,
        linker_mode,
        member_strict,
        pkg_content,
        cfg,
    ) else {
        return false;
    };
    if recorded_rel != current_rel {
        return false;
    }
    match current_id.as_deref() {
        Some(id) => recorded_id == id,
        // Without an id, a tree that should link to the global store doesn't.
        None => {
            recorded_id == "none"
                && (current_rel != "global"
                    || project_dir.join("node_modules").symlink_metadata().is_err())
        }
    }
}

/// Whether the recorded virtual store location and generation ID in
/// `install_hash` still match disk (catching deleted workspace root
/// `node_modules`, member-first installs migrating to a shared root store,
/// and `local` <-> `global` virtual store switches).
pub(crate) fn virtual_store_current_for_project_with_config(
    install_hash: &str,
    project_dir: &Path,
    cfg: &lpm_cli_config::GlobalConfig,
) -> bool {
    if let Some(recorded_flat_id) = install_hash
        .lines()
        .find_map(|line| line.strip_prefix("vs:flat:"))
    {
        let current_id = lpm_linker::v2::read_hoisted_v2_generation_id(project_dir);
        return match current_id.as_deref() {
            Some(id) => recorded_flat_id == id,
            None => recorded_flat_id == "none",
        };
    }
    let pkg_content = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .unwrap_or_default();
    let linker_mode = crate::linker_config::resolve_effective_linker_from_bytes(
        crate::linker_config::current_linker_override(),
        &pkg_content,
        cfg,
        project_dir,
    )
    .unwrap_or(lpm_linker::LinkerMode::Linked);
    let member_strict = crate::linker_config::resolve_effective_strict_hoist_for_linker_from_bytes(
        linker_mode,
        crate::linker_config::current_strict_hoist_override(),
        &pkg_content,
        cfg,
        project_dir,
    );
    virtual_store_current_for_project_with_linker_and_strict(
        install_hash,
        project_dir,
        linker_mode,
        member_strict,
        &pkg_content,
        cfg,
    )
}

fn current_virtual_store_signature(
    project_dir: &Path,
    linker_mode: lpm_linker::LinkerMode,
) -> (String, Option<String>) {
    if linker_mode == lpm_linker::LinkerMode::Hoisted {
        return (
            "flat".to_string(),
            lpm_linker::v2::read_hoisted_v2_generation_id(project_dir),
        );
    }
    let cfg = lpm_cli_config::GlobalConfig::load();
    let pkg_content = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .unwrap_or_default();
    let member_strict = crate::linker_config::resolve_effective_strict_hoist_for_linker_from_bytes(
        linker_mode,
        crate::linker_config::current_strict_hoist_override(),
        &pkg_content,
        &cfg,
        project_dir,
    );
    current_virtual_store_signature_with_linker_and_strict(
        project_dir,
        linker_mode,
        member_strict,
        &pkg_content,
        &cfg,
    )
    .unwrap_or_else(|| {
        current_virtual_store_signature_with_strict(project_dir, member_strict, &cfg)
    })
}

fn project_uses_other_virtual_store(project_dir: &Path, selected: lpm_store::StoreVersion) -> bool {
    let Ok(lpm_root) = lpm_common::LpmRoot::from_env() else {
        return false;
    };
    let other_links = match selected {
        lpm_store::StoreVersion::V1 => return false,
        lpm_store::StoreVersion::V2 => {
            lpm_store::v2::StoreV2Paths::from_lpm_root_v3(&lpm_root).links_root()
        }
        lpm_store::StoreVersion::V3 => {
            lpm_store::v2::StoreV2Paths::from_lpm_root(&lpm_root).links_root()
        }
    };
    lpm_linker::LayoutPaths::for_project(project_dir).is_v2_install(&other_links)
}

#[derive(Clone, Copy)]
struct FreshnessPaths<'a> {
    recorded_state: Option<&'a str>,
    project_dir: &'a Path,
    lockfile: Option<&'a lpm_lockfile::ProjectLockfile>,
    lock_path_override: Option<&'a Path>,
    enforce_node_modules_mtime: bool,
    allow_restamp_install_hash: bool,
    manifest_already_parsed: bool,
    resolved_import_method: Option<lpm_common::PackageImportMethod>,
}

impl<'a> FreshnessPaths<'a> {
    fn lockfile_path(self) -> std::borrow::Cow<'a, Path> {
        if let Some(path) = self.lock_path_override {
            return std::borrow::Cow::Borrowed(path);
        }
        self.lockfile.map_or_else(
            || {
                std::borrow::Cow::Owned(
                    crate::commands::install::workspace_lockfile::active_lockfile_path(
                        self.project_dir,
                    ),
                )
            },
            |project| std::borrow::Cow::Borrowed(project.path.as_path()),
        )
    }
}

const SYNC_NOOP_PROOF_VERSION_V2: &str = "v2";
const SYNC_NOOP_PROOF_VERSION_V3: &str = "v3";
const SYNC_NOOP_PROOF_VERSION_V4: &str = "v4";
const SYNC_NOOP_PROOF_VERSION_V5: &str = "v5";
const SYNC_NOOP_PROOF_VERSION: &str = "v6";
const SYNC_NOOP_FLAG_ELIGIBLE: u8 = 1 << 0;
const SYNC_NOOP_FLAG_HAS_NODE_ENGINES: u8 = 1 << 1;
const SYNC_NOOP_FLAG_AUTO_INSTALL_PEERS: u8 = 1 << 2;
const SYNC_NOOP_FLAG_FROZEN_OK: u8 = 1 << 3;
const SYNC_NOOP_FLAGS_MASK: u8 = SYNC_NOOP_FLAG_ELIGIBLE
    | SYNC_NOOP_FLAG_HAS_NODE_ENGINES
    | SYNC_NOOP_FLAG_AUTO_INSTALL_PEERS
    | SYNC_NOOP_FLAG_FROZEN_OK;

/// Regular-file identity stamp captured without following symlinks so
/// unchanged standalone manifests/lockfiles can skip re-reading and hashing
/// `lpm.lock` when their stamps match and are strictly older than
/// `.lpm/install-hash`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncNoopFileStamp {
    pub len: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    pub dev: u64,
    pub ino: u128,
}

impl SyncNoopFileStamp {
    pub fn from_path(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            let meta = std::fs::symlink_metadata(path).ok()?;
            Self::from_symlink_metadata(&meta)
        }
        #[cfg(windows)]
        {
            let stamp = lpm_common::windows_regular_file_stamp_from_path(path)?;
            Some(Self::from_windows_stamp(stamp))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            None
        }
    }

    #[cfg(windows)]
    fn from_windows_stamp(stamp: lpm_common::WindowsFileStamp) -> Self {
        Self {
            len: stamp.len,
            mtime_ns: stamp.mtime_ns,
            ctime_ns: stamp.ctime_ns,
            dev: stamp.identity.volume,
            ino: stamp.identity.file_id,
        }
    }

    #[cfg(not(windows))]
    pub fn from_symlink_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        if meta.file_type().is_symlink() {
            return None;
        }
        Self::from_regular_metadata(meta)
    }

    #[cfg(not(windows))]
    fn from_regular_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        #[cfg(not(unix))]
        {
            let _ = meta;
            None
        }
        #[cfg(unix)]
        {
            if !meta.is_file() {
                return None;
            }
            let modified = meta.modified().ok()?;
            let mtime_ns = modified.duration_since(UNIX_EPOCH).ok()?.as_nanos() as u64;
            use std::os::unix::fs::MetadataExt as _;
            let sec = u64::try_from(meta.ctime()).ok()?;
            let nsec = u64::try_from(meta.ctime_nsec()).ok()?;
            Some(Self {
                len: meta.len(),
                mtime_ns,
                ctime_ns: sec.saturating_mul(1_000_000_000).saturating_add(nsec),
                dev: meta.dev(),
                ino: u128::from(meta.ino()),
            })
        }
    }

    /// True when this file was last modified/changed strictly before the
    /// `.lpm/install-hash` stamp (guarding against same-quantum racily-clean edits).
    pub fn is_strictly_older_than(self, hash_stamp: Self) -> bool {
        self.mtime_ns < hash_stamp.mtime_ns && self.ctime_ns < hash_stamp.ctime_ns
    }

    /// True when both file timestamps are strictly in the past relative to
    /// `now_ns`, ensuring a rewrite of `.lpm/install-hash` can move past them
    /// instead of looping on future-dated timestamps.
    pub fn is_strictly_older_than_wall_clock(self, now_ns: u64) -> bool {
        self.mtime_ns < now_ns && self.ctime_ns < now_ns
    }

    fn format_compact(self) -> String {
        format!(
            "{},{},{},{},{}",
            self.len, self.mtime_ns, self.ctime_ns, self.dev, self.ino
        )
    }

    fn parse_compact(raw: &str) -> Option<Self> {
        let mut parts = raw.split(',');
        let len = parts.next()?.parse::<u64>().ok()?;
        let mtime_ns = parts.next()?.parse::<u64>().ok()?;
        let ctime_ns = parts.next()?.parse::<u64>().ok()?;
        let dev = parts.next()?.parse::<u64>().ok()?;
        let ino = parts.next()?.parse::<u128>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            len,
            mtime_ns,
            ctime_ns,
            dev,
            ino,
        })
    }
}

#[cfg(any(unix, windows, test))]
fn verified_descriptor_stamp(
    pre_fd: Option<SyncNoopFileStamp>,
    post_fd: Option<SyncNoopFileStamp>,
    post_path: Option<SyncNoopFileStamp>,
    byte_len: u64,
) -> Option<SyncNoopFileStamp> {
    let stamp = pre_fd?;
    (post_fd == Some(stamp) && post_path == Some(stamp) && stamp.len == byte_len).then_some(stamp)
}

pub fn read_regular_file_capped_with_stamp(
    path: &Path,
    cap: u64,
) -> Result<(Vec<u8>, Option<SyncNoopFileStamp>), lpm_common::BoundedReadError> {
    #[cfg(unix)]
    {
        let mut file = match lpm_common::open_nofollow(path) {
            Ok(file) => file,
            Err(source)
                if matches!(
                    source.raw_os_error(),
                    Some(libc::ELOOP) | Some(libc::EMLINK)
                ) =>
            {
                // Symlinked manifests remain readable without blocking on special files,
                // and never receive a regular-file stamp.
                let (bytes, _) = lpm_common::read_regular_file_capped_with_metadata(path, cap)?;
                return Ok((bytes, None));
            }
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Err(lpm_common::BoundedReadError::NotFound {
                    path: path.to_path_buf(),
                });
            }
            Err(source) => {
                return Err(lpm_common::BoundedReadError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        let pre_meta = file
            .metadata()
            .map_err(|source| lpm_common::BoundedReadError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if !pre_meta.is_file() {
            return Err(lpm_common::BoundedReadError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData, "not a regular file"),
            });
        }
        if pre_meta.len() > cap {
            return Err(lpm_common::BoundedReadError::TooLarge {
                path: path.to_path_buf(),
                limit: cap,
            });
        }
        let pre_fd = SyncNoopFileStamp::from_regular_metadata(&pre_meta);
        let bytes = lpm_common::read_opened_file_capped(&mut file, path, cap, pre_meta.len())?;
        let post_fd = file
            .metadata()
            .ok()
            .and_then(|meta| SyncNoopFileStamp::from_regular_metadata(&meta));
        let post_path = SyncNoopFileStamp::from_path(path);
        let stamp = verified_descriptor_stamp(pre_fd, post_fd, post_path, bytes.len() as u64);
        Ok((bytes, stamp))
    }
    #[cfg(windows)]
    {
        let mut file = match lpm_common::open_nofollow(path) {
            Ok(file) => file,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Err(lpm_common::BoundedReadError::NotFound {
                    path: path.to_path_buf(),
                });
            }
            Err(_) => {
                let bytes = lpm_common::read_file_capped(path, cap)?;
                return Ok((bytes, None));
            }
        };
        let pre_meta = file
            .metadata()
            .map_err(|source| lpm_common::BoundedReadError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if lpm_common::is_symlink_or_junction(&pre_meta) {
            drop(file);
            let bytes = lpm_common::read_file_capped(path, cap)?;
            return Ok((bytes, None));
        }
        if !pre_meta.is_file() {
            return Err(lpm_common::BoundedReadError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData, "not a regular file"),
            });
        }
        if pre_meta.len() > cap {
            return Err(lpm_common::BoundedReadError::TooLarge {
                path: path.to_path_buf(),
                limit: cap,
            });
        }
        let pre_fd = lpm_common::windows_regular_file_stamp_from_open_file(&file)
            .map(SyncNoopFileStamp::from_windows_stamp);
        let bytes = lpm_common::read_opened_file_capped(&mut file, path, cap, pre_meta.len())?;
        let post_fd = lpm_common::windows_regular_file_stamp_from_open_file(&file)
            .map(SyncNoopFileStamp::from_windows_stamp);
        let post_path = SyncNoopFileStamp::from_path(path);
        let stamp = verified_descriptor_stamp(pre_fd, post_fd, post_path, bytes.len() as u64);
        Ok((bytes, stamp))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let bytes = lpm_common::read_file_capped(path, cap)?;
        Ok((bytes, None))
    }
}

pub fn read_text_regular_file_capped_with_stamp(
    path: &Path,
    cap: u64,
) -> Result<(String, Option<SyncNoopFileStamp>), lpm_common::BoundedReadError> {
    let (bytes, stamp) = read_regular_file_capped_with_stamp(path, cap)?;
    let text =
        String::from_utf8(bytes).map_err(|source| lpm_common::BoundedReadError::InvalidUtf8 {
            path: path.to_path_buf(),
            source: source.utf8_error(),
        })?;
    Ok((text, stamp))
}

/// Checks that `content` is a valid JSON object without a top-level
/// `"workspaces"` property, using a zero-allocation key visitor (no `String`
/// allocations for unescaped keys, while still decoding JSON escapes such as
/// `"\u0077orkspaces"` and rejecting malformed JSON).
pub fn is_non_workspace_package_json_object(content: &str) -> bool {
    struct KeyIsWorkspaces(bool);

    impl<'de> serde::Deserialize<'de> for KeyIsWorkspaces {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct KeyVisitor;
            impl serde::de::Visitor<'_> for KeyVisitor {
                type Value = KeyIsWorkspaces;

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a JSON object key")
                }

                fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    Ok(KeyIsWorkspaces(value == "workspaces"))
                }

                fn visit_borrowed_str<E>(self, value: &str) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    Ok(KeyIsWorkspaces(value == "workspaces"))
                }
            }
            deserializer.deserialize_str(KeyVisitor)
        }
    }

    struct NonWorkspaceObjectVisitor;

    impl<'de> serde::de::Visitor<'de> for NonWorkspaceObjectVisitor {
        type Value = bool;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a package.json object")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut has_workspaces = false;
            while let Some(KeyIsWorkspaces(is_ws)) = map.next_key::<KeyIsWorkspaces>()? {
                if is_ws {
                    has_workspaces = true;
                }
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
            }
            Ok(!has_workspaces)
        }
    }

    struct NonWorkspaceObject(bool);

    impl<'de> serde::Deserialize<'de> for NonWorkspaceObject {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            deserializer
                .deserialize_map(NonWorkspaceObjectVisitor)
                .map(Self)
        }
    }

    serde_json::from_str::<NonWorkspaceObject>(lpm_common::strip_utf8_bom_str(content))
        .is_ok_and(|parsed| parsed.0)
}

pub fn sync_noop_content_digest_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(&digest[..16])
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Content-bound lockfile-summary proof stored on the optional `f:` line of
/// `.lpm/install-hash` so the synchronous up-to-date fast lane can verify
/// unchanged standalone installs without parsing `lpm.lock` TOML.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncNoopLockfileProof {
    pub lockfile_version: u32,
    pub pkg_digest: String,
    pub lock_digest: String,
    pub lockfile_eligible: bool,
    pub has_node_engines: bool,
    pub auto_install_peers: bool,
    pub frozen_ok: bool,
    pub package_extensions_checked: bool,
    pub routes_fingerprint: String,
    pub pkg_stamp: Option<SyncNoopFileStamp>,
    pub lock_stamp: Option<SyncNoopFileStamp>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncNoopLockfileProofInput {
    pub pkg_digest: String,
    pub lock_digest: String,
    pub lockfile_eligible: bool,
    pub has_node_engines: bool,
    pub auto_install_peers: bool,
    pub frozen_ok: bool,
    pub routes_fingerprint: String,
    pub pkg_stamp: Option<SyncNoopFileStamp>,
    pub lock_stamp: Option<SyncNoopFileStamp>,
}

impl SyncNoopLockfileProof {
    fn from_input(input: &SyncNoopLockfileProofInput) -> Self {
        Self {
            lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
            pkg_digest: input.pkg_digest.clone(),
            lock_digest: input.lock_digest.clone(),
            lockfile_eligible: input.lockfile_eligible,
            has_node_engines: input.has_node_engines,
            auto_install_peers: input.auto_install_peers,
            frozen_ok: input.frozen_ok,
            package_extensions_checked: true,
            routes_fingerprint: input.routes_fingerprint.clone(),
            pkg_stamp: input.pkg_stamp,
            lock_stamp: input.lock_stamp,
        }
    }

    fn format_line_value(&self) -> String {
        let mut flags = 0u8;
        if self.lockfile_eligible {
            flags |= SYNC_NOOP_FLAG_ELIGIBLE;
        }
        if self.has_node_engines {
            flags |= SYNC_NOOP_FLAG_HAS_NODE_ENGINES;
        }
        if self.auto_install_peers {
            flags |= SYNC_NOOP_FLAG_AUTO_INSTALL_PEERS;
        }
        if self.frozen_ok {
            flags |= SYNC_NOOP_FLAG_FROZEN_OK;
        }
        if let (Some(pkg_stamp), Some(lock_stamp)) = (self.pkg_stamp, self.lock_stamp) {
            format!(
                "{SYNC_NOOP_PROOF_VERSION}:{}:{}:{}:{flags:02x}:{}:{}:{}",
                self.lockfile_version,
                self.pkg_digest,
                self.lock_digest,
                self.routes_fingerprint,
                pkg_stamp.format_compact(),
                lock_stamp.format_compact(),
            )
        } else {
            format!(
                "{SYNC_NOOP_PROOF_VERSION_V2}:{}:{}:{}:{flags:02x}:{}",
                self.lockfile_version, self.pkg_digest, self.lock_digest, self.routes_fingerprint
            )
        }
    }

    pub fn parse_from_state(content: &str) -> Option<Self> {
        let mut parsed = None;
        for line in content.lines() {
            let Some(rest) = line.strip_prefix("f:") else {
                continue;
            };
            if parsed.is_some() {
                return None;
            }
            let mut parts = rest.split(':');
            let version_tag = parts.next()?;
            let (has_stamps, package_extensions_checked) = match version_tag {
                SYNC_NOOP_PROOF_VERSION => (true, true),
                SYNC_NOOP_PROOF_VERSION_V5
                | SYNC_NOOP_PROOF_VERSION_V4
                | SYNC_NOOP_PROOF_VERSION_V3 => (true, false),
                SYNC_NOOP_PROOF_VERSION_V2 => (false, false),
                _ => return None,
            };
            let lockfile_version = parts.next()?.parse::<u32>().ok()?;
            if lockfile_version != lpm_lockfile::LOCKFILE_VERSION {
                return None;
            }
            let pkg_digest = parts.next()?;
            let lock_digest = parts.next()?;
            let flags = u8::from_str_radix(parts.next()?, 16).ok()?;
            let routes_fingerprint = parts.next()?;
            let (pkg_stamp, lock_stamp) = if has_stamps {
                let pkg = SyncNoopFileStamp::parse_compact(parts.next()?)?;
                let lock = SyncNoopFileStamp::parse_compact(parts.next()?)?;
                (Some(pkg), Some(lock))
            } else {
                (None, None)
            };
            if parts.next().is_some()
                || flags & !SYNC_NOOP_FLAGS_MASK != 0
                || !is_lower_hex(pkg_digest, 32)
                || !is_lower_hex(lock_digest, 32)
                || !is_lower_hex(routes_fingerprint, 16)
            {
                return None;
            }
            parsed = Some(Self {
                lockfile_version,
                pkg_digest: pkg_digest.to_string(),
                lock_digest: lock_digest.to_string(),
                lockfile_eligible: flags & SYNC_NOOP_FLAG_ELIGIBLE != 0,
                has_node_engines: flags & SYNC_NOOP_FLAG_HAS_NODE_ENGINES != 0,
                auto_install_peers: flags & SYNC_NOOP_FLAG_AUTO_INSTALL_PEERS != 0,
                frozen_ok: flags & SYNC_NOOP_FLAG_FROZEN_OK != 0,
                package_extensions_checked,
                routes_fingerprint: routes_fingerprint.to_string(),
                pkg_stamp,
                lock_stamp,
            });
        }
        parsed
    }
}

/// Record or update the `f:` proof line in an existing `.lpm/install-hash`
/// file without changing any other metadata line. When `force_refresh` is true,
/// rewrites `.lpm/install-hash` even when the formatted proof text already
/// matches so a same-tick timestamp collision can self-heal onto the stamp path.
/// When `expected_header` is supplied, aborts cleanly if `.lpm/install-hash`
/// was concurrently modified by another install.
pub fn backfill_install_hash_sync_noop_proof_with_refresh(
    project_dir: &Path,
    proof_input: &SyncNoopLockfileProofInput,
    force_refresh: bool,
    expected_header: Option<(&str, &str, Option<SyncNoopFileStamp>)>,
) -> std::io::Result<bool> {
    let lock_path = lpm_common::project_install_lock(project_dir);
    let Ok(Some(_install_lock)) = lpm_common::try_acquire_exclusive_lock(lock_path) else {
        return Ok(false);
    };
    let hash_path = project_dir.join(".lpm").join("install-hash");
    let (content, current_stamp) = match read_text_regular_file_capped_with_stamp(
        &hash_path,
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(read) => read,
        Err(_) => return Ok(false),
    };
    if let Some((expected_hash, expected_mtime, expected_stamp)) = expected_header {
        let mut lines = content.lines();
        if lines.next() != Some(expected_hash) || lines.next() != Some(expected_mtime) {
            return Ok(false);
        }
        if expected_stamp.is_some() && current_stamp != expected_stamp {
            return Ok(false);
        }
    }
    let proof = SyncNoopLockfileProof::from_input(proof_input);
    let new_line = format!("f:{}", proof.format_line_value());
    let mut updated = String::with_capacity(content.len() + new_line.len() + 1);
    let mut replaced = false;
    for line in content.lines() {
        if line.starts_with("f:") {
            if !replaced {
                updated.push_str(&new_line);
                updated.push('\n');
                replaced = true;
            }
            continue;
        }
        updated.push_str(line);
        updated.push('\n');
    }
    if !replaced {
        updated.push_str(&new_line);
        updated.push('\n');
    }
    if updated == content && !force_refresh {
        return Ok(false);
    }
    write_state_file_owner_only(&hash_path, updated.as_bytes())?;
    Ok(true)
}

pub struct CachedMtimeMatch {
    pub lock_size: u64,
    pub pkg_stamp: Option<SyncNoopFileStamp>,
    pub lock_stamp: Option<SyncNoopFileStamp>,
    pub hash_stamp: Option<SyncNoopFileStamp>,
}

#[allow(clippy::too_many_arguments)]
pub fn check_cached_state_mtime_match(
    project_dir: &Path,
    lock_path: &Path,
    pkg_content: &str,
    cached_state: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    store_version: lpm_store::StoreVersion,
    context: InstallHashContext<'_>,
) -> Option<CachedMtimeMatch> {
    check_cached_state_mtime_match_with_import_method(
        project_dir,
        lock_path,
        pkg_content,
        cached_state,
        linker_mode,
        object_integrity_policy,
        store_version,
        context,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn check_cached_state_mtime_match_with_import_method(
    project_dir: &Path,
    lock_path: &Path,
    pkg_content: &str,
    cached_state: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    store_version: lpm_store::StoreVersion,
    context: InstallHashContext<'_>,
    resolved_import_method: Option<lpm_common::PackageImportMethod>,
) -> Option<CachedMtimeMatch> {
    let platform = PlatformTuple::current();
    try_mtime_fast_path_with_options(
        project_dir,
        lock_path,
        pkg_content,
        Some(cached_state),
        linker_mode,
        object_integrity_policy,
        &platform,
        store_version,
        context,
        true,
        resolved_import_method,
    )
    .map(|(_, sizes)| sizes)
}

fn try_mtime_fast_path(
    paths: FreshnessPaths<'_>,
    pkg_content: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    store_version: lpm_store::StoreVersion,
    context: InstallHashContext<'_>,
) -> Option<InstallState> {
    let lock_path = paths.lockfile_path();
    try_mtime_fast_path_with_options(
        paths.project_dir,
        &lock_path,
        pkg_content,
        paths.recorded_state,
        linker_mode,
        object_integrity_policy,
        platform,
        store_version,
        context,
        paths.enforce_node_modules_mtime,
        paths.resolved_import_method,
    )
    .map(|(state, _)| state)
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
fn try_mtime_fast_path_with_cached_content(
    project_dir: &Path,
    lock_path: &Path,
    pkg_content: &str,
    cached_state: Option<&str>,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    store_version: lpm_store::StoreVersion,
    context: InstallHashContext<'_>,
) -> Option<(InstallState, CachedMtimeMatch)> {
    try_mtime_fast_path_with_options(
        project_dir,
        lock_path,
        pkg_content,
        cached_state,
        linker_mode,
        object_integrity_policy,
        platform,
        store_version,
        context,
        true,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn try_mtime_fast_path_with_options(
    project_dir: &Path,
    lock_path: &Path,
    pkg_content: &str,
    cached_state: Option<&str>,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    store_version: lpm_store::StoreVersion,
    context: InstallHashContext<'_>,
    enforce_node_modules_mtime: bool,
    resolved_import_method: Option<lpm_common::PackageImportMethod>,
) -> Option<(InstallState, CachedMtimeMatch)> {
    let nm = project_dir.join("node_modules");
    if !nm.exists() {
        return None;
    }

    if package_json_needs_slow_freshness(pkg_content)
        || has_ancestor_workspace_yaml_or_yarnrc(project_dir)
    {
        return None;
    }

    // day-3 (F7a) — sentinel for "this project has local-
    // source deps; the fast path can't trust mtimes alone."
    let local_sources_sentinel = project_dir.join(".lpm").join("has-local-sources");
    if local_sources_sentinel.exists() {
        return None;
    }

    // D8c — bail to the slow path when a layout migration
    // is owed. The slow path's existence-check guard gates the same
    // predicate, but the mtime fast path skips that guard entirely
    // when manifest mtimes match. Returning `None` here forces the
    // caller to fall through to `check_install_state_with_content`
    // where the migration gate fires and `up_to_date = false` is
    // returned.
    if lpm_linker::LayoutPaths::for_project(project_dir).needs_layout_migration() {
        return None;
    }

    // v1 → virtual-store migration gate. Must mirror
    // the slow-path guard in `check_install_state_with_content`
    // because the mtime fast lane skips that function entirely on
    // mtime hits. Without this, an upgrade-in-place user whose
    // package.json + lpm.lock mtimes haven't changed would
    // permanently short-circuit at "up to date" and never run the
    // v1 → virtual-store wipe-and-rebuild sequence.
    if store_version.uses_virtual_store() {
        let legacy_isolated = project_dir.join(".lpm").join("wrappers");
        let legacy_hoisted = project_dir.join(".lpm").join("hoisted");
        if legacy_isolated.exists() || legacy_hoisted.exists() {
            return None;
        }
    }
    if project_uses_other_virtual_store(project_dir, store_version) {
        return None;
    }

    let hash_file = project_dir.join(".lpm").join("install-hash");
    let owned_content;
    let content = match cached_state {
        Some(content) => content,
        None => {
            owned_content = lpm_common::read_text_file_capped(
                &hash_file,
                lpm_common::STATE_FILE_SIZE_CAP_BYTES,
            )
            .ok()?;
            &owned_content
        }
    };
    let is_workspace_member = lock_path.parent() != Some(project_dir)
        || content.lines().any(|line| line.starts_with("u:workspace:"))
        || crate::workspace_discovery_cache::active_workspace_for_declared_member(project_dir)
            .is_some();
    if content.lines().any(|line| line.starts_with("pf:"))
        || (is_workspace_member
            && crate::workspace_discovery_cache::find_declared_member_workspace_with_root_patches(
                project_dir,
            )
            .is_some())
        || !layout_epoch_current(content)
        || !bin_shims_current(content)
        || !store_keys_current(content)
        || !install_script_rules_current(content)
        || !workspace_links_current(content, project_dir)
        || !strict_hoist_and_virtual_store_current(content, project_dir, pkg_content, linker_mode)
        || !package_import_method_current_with_resolved(
            content,
            project_dir,
            resolved_import_method,
        )
        || !unshared_packages_current(content, project_dir, pkg_content, || {
            lock_path.parent() == Some(project_dir)
        })
    {
        return None;
    }

    let mut lines = content.lines();
    let stored_hash = lines.next()?.trim();
    // v1 files have no second line → no mtime fast path available.
    let mtime_line = lines.next()?;
    let rest = mtime_line.strip_prefix("m:")?;
    let (pkg_ns_str, lock_ns_str) = rest.split_once(':')?;
    let stored_pkg_ns: u64 = pkg_ns_str.parse().ok()?;
    let stored_lock_ns: u64 = lock_ns_str.parse().ok()?;

    // v8: the install-hash carries `l:<linker_mode>`,
    // `i:<source|tree>`, and `p:<os>/<cpu>/<libc>` lines so the mtime
    // fast path can detect config or host-platform flips without
    // recomputing the full SHA-256.
    // Missing metadata means a legacy file; bail to the slow path where
    // the schema tag mismatch forces re-install.
    let linker_line = lines.next()?;
    let stored_linker = linker_line.strip_prefix("l:")?;
    if stored_linker != linker_mode.as_str() {
        return None;
    }

    let integrity_line = lines.next()?;
    let stored_integrity_policy = integrity_line.strip_prefix("i:")?;
    if stored_integrity_policy != object_integrity_policy.as_str() {
        return None;
    }

    let platform_line = lines.next()?;
    let stored_platform = platform_line.strip_prefix("p:")?;
    if stored_platform != platform_tuple_key(platform) {
        return None;
    }

    let source_analysis_line = lines.next()?;
    if source_analysis_line.strip_prefix("a:")? != context.security_analysis_policy.as_str() {
        return None;
    }

    match lines.next() {
        Some(engine_line) => {
            if engine_line.strip_prefix("e:")? != context.dependency_engine_key {
                return None;
            }
        }
        None if context.dependency_engine_key == "none" => {}
        None => return None,
    }

    let pkg_path = project_dir.join("package.json");
    let pkg_lmeta = std::fs::symlink_metadata(&pkg_path).ok()?;
    let (pkg_ns, pkg_is_regular) = if lpm_common::is_symlink_or_junction(&pkg_lmeta) {
        (mtime_ns_and_len(&pkg_path)?.0, false)
    } else if pkg_lmeta.is_file() {
        (mtime_ns_from_metadata(&pkg_lmeta)?, true)
    } else {
        return None;
    };
    // lpm.lock may be absent on a never-installed fast-lane entry; 0
    // sentinel lines up with the writer's convention.
    let (lock_ns, lock_size, lock_regular_meta) = match std::fs::symlink_metadata(lock_path) {
        Ok(meta) if lpm_common::is_symlink_or_junction(&meta) => {
            let (ns, len) = mtime_ns_and_len(lock_path).unwrap_or((0, 0));
            (ns, len, None)
        }
        Ok(meta) if meta.is_file() => {
            let ns = mtime_ns_from_metadata(&meta).unwrap_or(0);
            let len = meta.len();
            (ns, len, Some(meta))
        }
        _ => (0, 0, None),
    };

    if pkg_ns != stored_pkg_ns || lock_ns != stored_lock_ns {
        return None;
    }

    let pkg_stamp = if pkg_is_regular {
        #[cfg(windows)]
        {
            SyncNoopFileStamp::from_path(&pkg_path)
        }
        #[cfg(not(windows))]
        {
            SyncNoopFileStamp::from_symlink_metadata(&pkg_lmeta)
        }
    } else {
        None
    };
    let lock_stamp = match lock_regular_meta {
        Some(meta) => {
            #[cfg(windows)]
            {
                let _ = meta;
                SyncNoopFileStamp::from_path(lock_path)
            }
            #[cfg(not(windows))]
            {
                SyncNoopFileStamp::from_symlink_metadata(&meta)
            }
        }
        None => None,
    };

    match parse_verified_file_stamps(content) {
        VerifiedFileStampsParse::Valid(expected_pkg_stamp, expected_lock_stamp) => {
            if pkg_stamp != Some(expected_pkg_stamp) || lock_stamp != expected_lock_stamp {
                return None;
            }
            if expected_lock_stamp.is_none() && lock_ns != 0 {
                return None;
            }
        }
        VerifiedFileStampsParse::Malformed => return None,
        VerifiedFileStampsParse::Absent => {}
    }

    if obsolete_binary_lockfile_remains(lock_path) {
        return None;
    }

    let hash_lmeta = std::fs::symlink_metadata(&hash_file).ok()?;
    let (hash_ns, hash_is_regular, hash_mtime) = if lpm_common::is_symlink_or_junction(&hash_lmeta)
    {
        let meta = std::fs::metadata(&hash_file).ok()?;
        let modified = meta.modified().ok()?;
        (mtime_ns_from_metadata(&meta)?, false, modified)
    } else if hash_lmeta.is_file() {
        let modified = hash_lmeta.modified().ok()?;
        (mtime_ns_from_metadata(&hash_lmeta)?, true, modified)
    } else {
        return None;
    };
    if enforce_node_modules_mtime {
        // External-modification check: if anything under node_modules, its
        // virtual store, its ownership manifest, or any watched scope/bin/nested
        // subdir was touched since the hash file (or its stamp changed within
        // the same tick), fall back to the full verification path (which checks
        // ownership manifests, workspace links, and foreign package managers).
        let tracked_store =
            tracked_virtual_store_dir(project_dir, content, linker_mode, store_version);
        let current_dir_stamp = capture_install_dir_stamp(&nm, tracked_store.as_deref())?;
        if current_dir_stamp.nm_mtime_ns > hash_ns {
            return None;
        }
        if tracked_store.is_some() && current_dir_stamp.store_mtime_ns > hash_ns {
            return None;
        }
        let (current_manifest_meta, manifest_path_present) =
            probe_ownership_manifest_meta(project_dir, linker_mode);
        let recorded_manifest_stamp = parse_ownership_manifest_stamp(content);
        if recorded_manifest_stamp.is_none() && content.lines().any(|line| line.starts_with("om:"))
        {
            return None;
        }
        if let Some(ref rec_om) = recorded_manifest_stamp {
            let meta_matches = current_manifest_meta
                .as_ref()
                .is_some_and(|(_, size, mtime_ns)| {
                    *size == rec_om.size && *mtime_ns == rec_om.mtime_ns
                });
            if !meta_matches {
                return None;
            }
        }
        let has_manifest = current_manifest_meta.is_some() || manifest_path_present;
        let recorded_dir_stamp = parse_install_dir_stamp(content);
        if has_manifest && (recorded_dir_stamp.is_none() || recorded_manifest_stamp.is_none()) {
            return None;
        }
        let recorded_subdir_stamp = parse_install_subdir_stamp(content);
        if content.lines().any(|line| line.starts_with("sd:")) && recorded_subdir_stamp.is_none() {
            return None;
        }
        let (subdir_changed, subdir_max_mtime_ns) =
            verify_install_subdir_stamp(&nm, recorded_subdir_stamp.as_ref());
        if subdir_changed || subdir_max_mtime_ns.is_some_and(|st| st > hash_ns) {
            return None;
        }
        if let Some(rec) = recorded_dir_stamp {
            let nm_changed = (rec.nm_mtime_ns != 0 && current_dir_stamp.nm_mtime_ns == 0)
                || current_dir_stamp.nm_mtime_ns > rec.nm_mtime_ns
                || current_dir_stamp.nm_nlink != rec.nm_nlink
                || (has_manifest && current_dir_stamp.nm_mtime_ns != rec.nm_mtime_ns);
            let store_changed = (rec.store_mtime_ns != 0 && current_dir_stamp.store_mtime_ns == 0)
                || current_dir_stamp.store_mtime_ns != rec.store_mtime_ns
                || current_dir_stamp.store_nlink != rec.store_nlink;
            if nm_changed || store_changed {
                return None;
            }
        }
        if (current_dir_stamp.nm_mtime_ns == hash_ns
            || (tracked_store.is_some() && current_dir_stamp.store_mtime_ns == hash_ns)
            || subdir_max_mtime_ns.is_some_and(|st| st == hash_ns))
            && has_manifest
        {
            return None;
        }
        // Only pay the foreign-PM lstat probes when the directory stamp is
        // absent or still inside the same-tick window; any foreign marker
        // written into `node_modules/` advances its mtime and nlink.
        if (recorded_dir_stamp.is_none() || current_dir_stamp.nm_mtime_ns >= hash_ns)
            && lpm_linker::v2::detect_foreign_package_manager(project_dir).is_some()
        {
            return None;
        }
        if store_version.uses_virtual_store() && owned_package_symlinks_broken(&nm) {
            return None;
        }
    } else if !nm.is_dir()
        || (store_version.uses_virtual_store() && owned_package_symlinks_broken(&nm))
    {
        return None;
    }
    let _ = hash_mtime;
    let hash_stamp = if hash_is_regular {
        #[cfg(windows)]
        {
            SyncNoopFileStamp::from_path(&hash_file)
        }
        #[cfg(not(windows))]
        {
            SyncNoopFileStamp::from_symlink_metadata(&hash_lmeta)
        }
    } else {
        None
    };

    Some((
        InstallState {
            up_to_date: true,
            hash: Some(stored_hash.to_string()),
        },
        CachedMtimeMatch {
            lock_size,
            pkg_stamp,
            lock_stamp,
            hash_stamp,
        },
    ))
}

pub fn package_json_needs_slow_freshness(pkg_content: &str) -> bool {
    pkg_content.contains("\"file:")
        || pkg_content.contains("\"link:")
        || pkg_content.contains("\"workspace:.")
        || pkg_content.contains("\"workspaces\"")
        || pkg_content.contains("\"catalog:")
        || pkg_content.contains("\"injected\"")
        || pkg_content.contains("\"patchedDependencies\"")
        || package_json_has_bare_local_dep(pkg_content)
}

fn package_json_has_bare_local_dep(pkg_content: &str) -> bool {
    let has_backslash = pkg_content.contains('\\');
    let has_dep_section = has_backslash
        || pkg_content.contains("\"dependencies\"")
        || pkg_content.contains("\"devDependencies\"")
        || pkg_content.contains("\"optionalDependencies\"")
        || pkg_content.contains("\"peerDependencies\"");
    if !has_dep_section {
        return false;
    }
    let may_have_bare_path = has_backslash
        || pkg_content.contains("./")
        || pkg_content.contains("../")
        || pkg_content.contains("\"/")
        || pkg_content.contains(" /")
        || pkg_content.contains("\t/");
    if !may_have_bare_path {
        return false;
    }

    struct DepValIsBareLocal(bool);
    impl<'de> serde::Deserialize<'de> for DepValIsBareLocal {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct ValVisitor;
            impl<'de> serde::de::Visitor<'de> for ValVisitor {
                type Value = DepValIsBareLocal;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a dependency specifier")
                }
                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(DepValIsBareLocal(
                        lpm_resolver::specifier::is_bare_local_path(v.trim()),
                    ))
                }
                fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                    Ok(DepValIsBareLocal(
                        lpm_resolver::specifier::is_bare_local_path(v.trim()),
                    ))
                }
                fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                    Ok(DepValIsBareLocal(false))
                }
                fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                    Ok(DepValIsBareLocal(false))
                }
                fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                    Ok(DepValIsBareLocal(false))
                }
                fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                    Ok(DepValIsBareLocal(false))
                }
                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(DepValIsBareLocal(false))
                }
                fn visit_none<E>(self) -> Result<Self::Value, E> {
                    Ok(DepValIsBareLocal(false))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                    Ok(DepValIsBareLocal(false))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    while map
                        .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                        .is_some()
                    {}
                    Ok(DepValIsBareLocal(false))
                }
            }
            deserializer.deserialize_any(ValVisitor)
        }
    }

    struct DepMapHasBarePath(bool);
    impl<'de> serde::Deserialize<'de> for DepMapHasBarePath {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct MapVisitor;
            impl<'de> serde::de::Visitor<'de> for MapVisitor {
                type Value = DepMapHasBarePath;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a dependency map")
                }

                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut found = false;
                    while map.next_key::<serde::de::IgnoredAny>()?.is_some() {
                        if found {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        } else if map.next_value::<DepValIsBareLocal>()?.0 {
                            found = true;
                        }
                    }
                    Ok(DepMapHasBarePath(found))
                }

                fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                    Ok(DepMapHasBarePath(false))
                }
                fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                    Ok(DepMapHasBarePath(false))
                }
                fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                    Ok(DepMapHasBarePath(false))
                }
                fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                    Ok(DepMapHasBarePath(false))
                }
                fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                    Ok(DepMapHasBarePath(false))
                }
                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(DepMapHasBarePath(false))
                }
                fn visit_none<E>(self) -> Result<Self::Value, E> {
                    Ok(DepMapHasBarePath(false))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                    Ok(DepMapHasBarePath(false))
                }
            }
            deserializer.deserialize_any(MapVisitor)
        }
    }

    struct ManifestHasBareLocalDep(bool);
    impl<'de> serde::Deserialize<'de> for ManifestHasBareLocalDep {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct RootVisitor;
            impl<'de> serde::de::Visitor<'de> for RootVisitor {
                type Value = ManifestHasBareLocalDep;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a package.json object")
                }

                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut found = false;
                    while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                        if !found
                            && matches!(
                                key.as_ref(),
                                "dependencies"
                                    | "devDependencies"
                                    | "optionalDependencies"
                                    | "peerDependencies"
                            )
                        {
                            found |= map.next_value::<DepMapHasBarePath>()?.0;
                        } else {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                    Ok(ManifestHasBareLocalDep(found))
                }
            }
            deserializer.deserialize_map(RootVisitor)
        }
    }

    serde_json::from_str::<ManifestHasBareLocalDep>(lpm_common::strip_utf8_bom_str(pkg_content))
        .is_ok_and(|parsed| parsed.0)
}

fn mtime_ns_from_metadata(metadata: &std::fs::Metadata) -> Option<u64> {
    let modified = metadata.modified().ok()?;
    let dur = modified.duration_since(UNIX_EPOCH).ok()?;
    // `as_nanos` returns u128; narrow to u64 — safe until year 2554.
    Some(dur.as_nanos() as u64)
}

/// Return the modified-time (nanoseconds since Unix epoch) and byte length of
/// `path` from a single `stat` syscall.
fn mtime_ns_and_len(path: &Path) -> Option<(u64, u64)> {
    let metadata = std::fs::metadata(path).ok()?;
    Some((mtime_ns_from_metadata(&metadata)?, metadata.len()))
}

/// Return the modified-time of `path` as nanoseconds since the Unix
/// epoch. Returns `None` if the file is missing or the filesystem does
/// not expose mtime (neither of which should happen for the files the
/// install-state machinery cares about).
#[cfg(test)]
fn mtime_ns(path: &Path) -> Option<u64> {
    mtime_ns_and_len(path).map(|(ns, _)| ns)
}

/// An install has to run while an `lpm.lockb` from an earlier LPM CLI sits
/// beside the lockfile, because the install is what removes it.
fn obsolete_binary_lockfile_remains(lockfile_path: &Path) -> bool {
    if !lockfile_path.exists() {
        return false;
    }
    let binary_path = lockfile_path.with_file_name(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME);
    match std::fs::symlink_metadata(&binary_path) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Write `.lpm/install-hash` using the default source-integrity policy.
/// Production install code should use [`write_install_hash_with_integrity`]
/// after resolving the effective config chain.
pub fn write_install_hash(
    project_dir: &Path,
    hash: &str,
    linker_mode: lpm_linker::LinkerMode,
) -> std::io::Result<()> {
    write_install_hash_with_integrity(
        project_dir,
        hash,
        linker_mode,
        ObjectIntegrityPolicy::Source,
    )
}

/// Write `.lpm/install-hash` with the freshness hash plus mtime, linker,
/// integrity-policy, platform, and dependency-engine metadata.
/// Callers provide the pre-computed hash, the linker mode, and the v2 object
/// integrity policy that were effective for the install. The metadata lets the
/// mtime fast path detect config, host-platform, and dependency-engine context
/// changes without recomputing the full SHA-256 or parsing the lockfile.
///
/// On any failure reading an mtime (typically missing lpm.lock on a
/// dependency-less project), falls back to a `0` sentinel. A mismatch
/// between `0`-stored and a later real mtime simply falls through to
/// the full hash path — still correct, just not fast.
///
/// Writes `.lpm/install-hash` atomically via `fs::write`, same as the
/// prior byte-string-only writes — the ManifestTransaction snapshot
/// machinery is unaffected.
pub fn write_install_hash_with_integrity(
    project_dir: &Path,
    hash: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
) -> std::io::Result<()> {
    let platform = PlatformTuple::current();
    write_install_hash_with_integrity_and_platform(
        project_dir,
        hash,
        linker_mode,
        object_integrity_policy,
        &platform,
    )
}

pub fn write_install_hash_with_integrity_and_platform(
    project_dir: &Path,
    hash: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
) -> std::io::Result<()> {
    write_install_hash_with_integrity_platform_and_dependency_engine(
        project_dir,
        hash,
        linker_mode,
        object_integrity_policy,
        platform,
        "none",
        None,
    )
}

pub fn release_age_freshness_key(
    min_age_secs: u64,
    checks_locked_versions: bool,
    excludes: &[String],
    allow_unverifiable_registries: &[String],
    allow_new: bool,
    resolution_mode: lpm_resolver::ResolutionMode,
    before_cutoff_nanos: Option<i128>,
) -> Option<String> {
    let strict_part = if !checks_locked_versions || min_age_secs == 0 || allow_new {
        None
    } else {
        let mut normalized: Vec<&str> = excludes.iter().map(String::as_str).collect();
        normalized.sort_unstable();
        normalized.dedup();
        let mut hasher = Sha256::new();
        for selector in normalized {
            hasher.update(selector.as_bytes());
            hasher.update(b"\x00");
        }
        let digest = hasher.finalize();
        if allow_unverifiable_registries.is_empty() {
            Some(format!(
                "strict:{min_age_secs}:{}",
                hex::encode(&digest[..8])
            ))
        } else {
            let mut normalized_regs: Vec<&str> = allow_unverifiable_registries
                .iter()
                .map(String::as_str)
                .collect();
            normalized_regs.sort_unstable();
            normalized_regs.dedup();
            let mut reg_hasher = Sha256::new();
            for entry in normalized_regs {
                reg_hasher.update(entry.as_bytes());
                reg_hasher.update(b"\x00");
            }
            let reg_digest = reg_hasher.finalize();
            Some(format!(
                "strict:{min_age_secs}:{}:allow:{}",
                hex::encode(&digest[..8]),
                hex::encode(&reg_digest[..8]),
            ))
        }
    };
    let age_before_part = match (strict_part, before_cutoff_nanos) {
        (Some(strict), Some(before)) => Some(format!("{strict}:before:{before}")),
        (Some(strict), None) => Some(strict),
        (None, Some(before)) => Some(format!("before:{before}")),
        (None, None) => None,
    };
    let mode_part = resolution_mode_freshness_key(resolution_mode);
    match (age_before_part, mode_part) {
        (None, None) => None,
        (Some(age_before), None) => Some(age_before),
        (None, Some(mode)) => Some(mode),
        (Some(age_before), Some(mode)) => Some(format!("{age_before}|{mode}")),
    }
}

/// The libc answers the recorded tree was built with, from its `c:` line.
pub fn parse_libc_answers_line(content: &str) -> Option<&str> {
    let mut found = None;
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("c:") else {
            continue;
        };
        if found.is_some() || rest.is_empty() {
            return None;
        }
        found = Some(rest);
    }
    found
}

pub fn resolution_mode_freshness_key(
    resolution_mode: lpm_resolver::ResolutionMode,
) -> Option<String> {
    match resolution_mode {
        lpm_resolver::ResolutionMode::Highest => None,
        lpm_resolver::ResolutionMode::LowestDirect => {
            Some(format!("mode:{}", resolution_mode.as_str()))
        }
    }
}

pub fn parse_release_age_policy_line(content: &str) -> Option<&str> {
    let mut found = None;
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("g:") else {
            continue;
        };
        if found.is_some() || rest.is_empty() {
            return None;
        }
        found = Some(rest);
    }
    found
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityVerificationFreshness {
    pub key: String,
    pub requires_recorded: bool,
    pub unlock_backed: bool,
}

pub fn security_verification_freshness_key(
    verify_registry_signatures: bool,
    sigstore_verify: lpm_common::EnforceMode,
    sigstore_scope: crate::provenance_fetch::VerificationScope,
    sigstore_availability: crate::provenance_fetch::AvailabilityMode,
    trust_policy_mode: lpm_resolver::TrustPolicyMode,
    trust_policy_ignore_after_secs: Option<u64>,
    trust_policy_exclude: &[String],
) -> String {
    let sig_flag = u8::from(verify_registry_signatures);
    let ss_verify = match sigstore_verify {
        lpm_common::EnforceMode::Off => "off",
        lpm_common::EnforceMode::Warn => "warn",
        lpm_common::EnforceMode::Deny => "deny",
    };
    let ss_scope = if sigstore_scope.verifies_all() {
        "all"
    } else {
        "approved"
    };
    let ss_avail = if sigstore_availability.is_strict() {
        "strict"
    } else {
        "degraded"
    };
    let tp_mode = trust_policy_mode.as_str();
    let tp_ignore = trust_policy_ignore_after_secs.unwrap_or(0);
    let mut normalized: Vec<&str> = trust_policy_exclude.iter().map(String::as_str).collect();
    normalized.sort_unstable();
    normalized.dedup();
    let mut hasher = Sha256::new();
    for selector in normalized {
        hasher.update(selector.as_bytes());
        hasher.update(b"\x00");
    }
    let digest = hasher.finalize();
    let tp_excludes_hash = hex::encode(&digest[..8]);
    format!(
        "v1:sig={sig_flag}:ss={ss_verify},{ss_scope},{ss_avail}:tp={tp_mode},{tp_ignore},{tp_excludes_hash}"
    )
}

pub fn security_verification_requires_recorded_proof(
    verify_registry_signatures: bool,
    sigstore_scope: crate::provenance_fetch::VerificationScope,
    sigstore_availability: crate::provenance_fetch::AvailabilityMode,
    trust_policy_mode: lpm_resolver::TrustPolicyMode,
) -> bool {
    verify_registry_signatures
        || sigstore_scope.verifies_all()
        || sigstore_availability.is_strict()
        || trust_policy_mode.is_no_downgrade()
}

pub const SECURITY_VERIFICATION_WITHHELD_KEY: &str = "withheld:exception";
const SECURITY_VERIFICATION_WITHHELD_PREFIX: &str = "withheld:exception|";

pub fn security_verification_withheld_key(effective_key: &str) -> String {
    format!("{SECURITY_VERIFICATION_WITHHELD_PREFIX}{effective_key}")
}

pub fn is_security_verification_withheld_key(recorded_key: &str) -> bool {
    recorded_key == SECURITY_VERIFICATION_WITHHELD_KEY
        || recorded_key.starts_with(SECURITY_VERIFICATION_WITHHELD_PREFIX)
}

pub fn security_verification_env_override_active() -> bool {
    std::env::var_os("LPM_VERIFY_REGISTRY_SIGNATURES").is_some_and(|value| !value.is_empty())
        || std::env::var_os("LPM_PROVENANCE_ENFORCE").is_some_and(|value| !value.is_empty())
}

fn default_security_verification_key() -> String {
    security_verification_freshness_key(
        false,
        lpm_common::EnforceMode::Deny,
        crate::provenance_fetch::VerificationScope::Approved,
        crate::provenance_fetch::AvailabilityMode::BestEffort,
        lpm_resolver::TrustPolicyMode::Off,
        None,
        &[],
    )
}

#[derive(Debug, Clone)]
pub enum ReadonlySecurityVerificationState {
    DefaultOnly,
    Effective(SecurityVerificationFreshness),
    Invalid,
}

impl ReadonlySecurityVerificationState {
    pub fn is_unlock_backed(&self) -> bool {
        matches!(self, Self::Effective(current) if current.unlock_backed)
    }

    pub fn allows_verified_marker(&self) -> bool {
        match self {
            Self::DefaultOnly => true,
            Self::Effective(current) => !current.unlock_backed,
            Self::Invalid => false,
        }
    }

    pub fn matches_preflight(&self, recorded_key: Option<&str>) -> bool {
        let effective_recorded = match recorded_key {
            Some(key) if key == SECURITY_VERIFICATION_WITHHELD_KEY => None,
            Some(key) => Some(
                key.strip_prefix(SECURITY_VERIFICATION_WITHHELD_PREFIX)
                    .unwrap_or(key),
            ),
            None => None,
        };
        match self {
            Self::Invalid => false,
            Self::DefaultOnly => match effective_recorded {
                None => true,
                Some(key) => key == default_security_verification_key(),
            },
            Self::Effective(current) => match effective_recorded {
                Some(key) => key == current.key,
                None => !current.requires_recorded,
            },
        }
    }
}

pub fn resolve_security_verification_freshness_readonly_with_effective(
    effective_posture: &crate::security_approval::EffectiveAuthorizedPosture,
    global: &lpm_cli_config::GlobalConfig,
    project_dir: Option<&Path>,
) -> Result<SecurityVerificationFreshness, lpm_common::LpmError> {
    let unlocks_cache = crate::trust_policy_config::ReadonlyUnlockCache::new();
    resolve_security_verification_freshness_readonly_with_effective_and_unlocks(
        effective_posture,
        global,
        project_dir,
        &unlocks_cache,
    )
}

pub fn resolve_security_verification_freshness_readonly_with_effective_and_unlocks(
    effective_posture: &crate::security_approval::EffectiveAuthorizedPosture,
    global: &lpm_cli_config::GlobalConfig,
    project_dir: Option<&Path>,
    unlocks_cache: &crate::trust_policy_config::ReadonlyUnlockCache,
) -> Result<SecurityVerificationFreshness, lpm_common::LpmError> {
    let verify_registry_signatures =
        crate::install::registry_signature_verification_enabled(global);
    let trust =
        crate::trust_policy_config::resolve_trust_policy_config_readonly_with_effective_and_unlocks(
            effective_posture,
            global,
            project_dir,
            unlocks_cache,
        )?;
    build_security_verification_freshness(
        effective_posture,
        global,
        verify_registry_signatures,
        trust.mode,
        trust.ignore_after_secs,
        &trust.excludes,
        trust.used_unlock,
    )
}

#[derive(Debug, Clone)]
enum ReadonlySecurityVerificationBase {
    Invalid,
    DefaultOnly,
    Effective(Box<crate::security_approval::EffectiveAuthorizedPosture>),
}

/// Loads `GlobalConfig` / managed policy / approved posture once in memory,
/// and lazily loads active unlock grants at most once, so workspace freshness
/// fallback evaluates per-target project unlock grants in O(N) instead of O(N²).
pub struct ReadonlySecurityVerificationResolver<'a> {
    global: &'a lpm_cli_config::GlobalConfig,
    base: ReadonlySecurityVerificationBase,
    unlocks: crate::trust_policy_config::ReadonlyUnlockCache,
}

impl<'a> ReadonlySecurityVerificationResolver<'a> {
    pub fn new(global: &'a lpm_cli_config::GlobalConfig, global_config_valid: bool) -> Self {
        let unlocks = crate::trust_policy_config::ReadonlyUnlockCache::new();
        if !global_config_valid {
            return Self {
                global,
                base: ReadonlySecurityVerificationBase::Invalid,
                unlocks,
            };
        }
        let needs_effective_load = security_verification_env_override_active()
            || global_config_requires_recorded_security_verification(global)
            || crate::security_approval::managed_policy_path().exists()
            || crate::security_approval::approved_posture_path()
                .ok()
                .is_some_and(|path| path.exists());
        if !needs_effective_load {
            return Self {
                global,
                base: ReadonlySecurityVerificationBase::DefaultOnly,
                unlocks,
            };
        }
        match crate::security_approval::load_effective_authorized_posture_readonly() {
            Ok(effective_posture) => Self {
                global,
                base: ReadonlySecurityVerificationBase::Effective(Box::new(effective_posture)),
                unlocks,
            },
            Err(_) => Self {
                global,
                base: ReadonlySecurityVerificationBase::Invalid,
                unlocks,
            },
        }
    }

    pub fn resolve_for_project(
        &self,
        project_dir: Option<&Path>,
    ) -> ReadonlySecurityVerificationState {
        match &self.base {
            ReadonlySecurityVerificationBase::Invalid => ReadonlySecurityVerificationState::Invalid,
            ReadonlySecurityVerificationBase::DefaultOnly => {
                ReadonlySecurityVerificationState::DefaultOnly
            }
            ReadonlySecurityVerificationBase::Effective(effective_posture) => {
                match resolve_security_verification_freshness_readonly_with_effective_and_unlocks(
                    effective_posture,
                    self.global,
                    project_dir,
                    &self.unlocks,
                ) {
                    Ok(current) => ReadonlySecurityVerificationState::Effective(current),
                    Err(_) => ReadonlySecurityVerificationState::Invalid,
                }
            }
        }
    }
}

pub fn resolve_security_verification_readonly(
    cfg: &lpm_cli_config::GlobalConfig,
    project_dir: Option<&Path>,
) -> ReadonlySecurityVerificationState {
    ReadonlySecurityVerificationResolver::new(cfg, true).resolve_for_project(project_dir)
}

pub fn security_verification_proof_withheld_for_exceptions(
    effective_posture: &crate::security_approval::EffectiveAuthorizedPosture,
    verify_policy: &crate::provenance_fetch::VerifyPolicy,
    drift_ignore_policy: &crate::provenance_fetch::DriftIgnorePolicy,
) -> bool {
    let rank = |m: lpm_common::EnforceMode| match m {
        lpm_common::EnforceMode::Off => 0u8,
        lpm_common::EnforceMode::Warn => 1u8,
        lpm_common::EnforceMode::Deny => 2u8,
    };
    !matches!(
        verify_policy.skip,
        crate::provenance_fetch::SkipPolicy::None
    ) || !matches!(
        drift_ignore_policy,
        crate::provenance_fetch::DriftIgnorePolicy::EnforceAll
    ) || rank(verify_policy.enforce) < rank(effective_posture.posture.sigstore_verify())
}

pub fn security_verification_freshness_matches(
    recorded: Option<&str>,
    current: &SecurityVerificationFreshness,
) -> bool {
    match recorded {
        Some(recorded_key) if is_security_verification_withheld_key(recorded_key) => false,
        Some(recorded_key) => recorded_key == current.key,
        None => !current.requires_recorded,
    }
}

pub fn parse_security_verification_line(content: &str) -> Option<&str> {
    let mut found = None;
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("q:") else {
            continue;
        };
        if found.is_some() || rest.is_empty() {
            return None;
        }
        found = Some(rest);
    }
    found
}

fn effective_sigstore_verify_mode(
    effective_posture: &crate::security_approval::EffectiveAuthorizedPosture,
    global: &lpm_cli_config::GlobalConfig,
) -> lpm_common::EnforceMode {
    let env_value = std::env::var("LPM_PROVENANCE_ENFORCE").ok();
    let (requested, _) = lpm_common::EnforceMode::resolve_from_chain(env_value.as_deref(), || {
        global.get_sigstore_verify()
    });
    let floor = effective_posture.posture.sigstore_verify();
    let rank = |m: lpm_common::EnforceMode| match m {
        lpm_common::EnforceMode::Off => 0u8,
        lpm_common::EnforceMode::Warn => 1u8,
        lpm_common::EnforceMode::Deny => 2u8,
    };
    if rank(requested) >= rank(floor) {
        requested
    } else {
        floor
    }
}

pub fn build_security_verification_freshness(
    effective_posture: &crate::security_approval::EffectiveAuthorizedPosture,
    global: &lpm_cli_config::GlobalConfig,
    verify_registry_signatures: bool,
    trust_policy_mode: lpm_resolver::TrustPolicyMode,
    trust_policy_ignore_after_secs: Option<u64>,
    trust_policy_exclude: &[lpm_resolver::TrustPolicyExclusion],
    unlock_backed: bool,
) -> Result<SecurityVerificationFreshness, lpm_common::LpmError> {
    let sigstore_verify = effective_sigstore_verify_mode(effective_posture, global);
    let sigstore_scope = crate::provenance_fetch::VerificationScope::from_config(
        global.get_sigstore_scope().as_deref(),
    )?;
    let sigstore_availability = crate::provenance_fetch::AvailabilityMode::from_config(
        global.get_sigstore_availability().as_deref(),
    )?;
    let trust_excludes: Vec<String> = trust_policy_exclude
        .iter()
        .map(ToString::to_string)
        .collect();
    let key = security_verification_freshness_key(
        verify_registry_signatures,
        sigstore_verify,
        sigstore_scope,
        sigstore_availability,
        trust_policy_mode,
        trust_policy_ignore_after_secs,
        &trust_excludes,
    );
    let requires_recorded = security_verification_requires_recorded_proof(
        verify_registry_signatures,
        sigstore_scope,
        sigstore_availability,
        trust_policy_mode,
    );
    Ok(SecurityVerificationFreshness {
        key,
        requires_recorded,
        unlock_backed,
    })
}

pub fn resolve_security_verification_freshness(
    effective_posture: &crate::security_approval::EffectiveAuthorizedPosture,
    global: &lpm_cli_config::GlobalConfig,
    project_dir: &Path,
    json_output: bool,
) -> Result<SecurityVerificationFreshness, lpm_common::LpmError> {
    let verify_registry_signatures =
        crate::install::registry_signature_verification_enabled(global);
    let trust = crate::trust_policy_config::resolve_runtime_trust_policy_config_with_effective(
        effective_posture,
        global,
        project_dir,
        json_output,
    )?;
    build_security_verification_freshness(
        effective_posture,
        global,
        verify_registry_signatures,
        trust.mode,
        trust.ignore_after_secs,
        &trust.excludes,
        trust.used_unlock,
    )
}

pub fn global_config_requires_recorded_security_verification(
    global: &lpm_cli_config::GlobalConfig,
) -> bool {
    let sig = crate::install::registry_signature_verification_enabled(global);
    let scope = crate::provenance_fetch::VerificationScope::from_config(
        global.get_sigstore_scope().as_deref(),
    )
    .map_or(true, |s| s.verifies_all());
    let avail = crate::provenance_fetch::AvailabilityMode::from_config(
        global.get_sigstore_availability().as_deref(),
    )
    .map_or(true, |a| a.is_strict());
    let tp = crate::trust_policy_config::trust_policy_request(global)
        .map_or(true, |req| req.mode.is_no_downgrade());
    sig || scope || avail || tp
}

fn parse_recorded_linker_line(content: &str) -> Option<lpm_linker::LinkerMode> {
    content
        .lines()
        .find_map(|line| line.strip_prefix("l:"))
        .and_then(|raw| lpm_linker::LinkerMode::parse_str(raw).ok())
}

fn parse_recorded_linker_override_base_line(content: &str) -> Option<lpm_linker::LinkerMode> {
    content
        .lines()
        .find_map(|line| line.strip_prefix("lo:"))
        .and_then(|raw| lpm_linker::LinkerMode::parse_str(raw).ok())
}

fn resolve_recorded_linker_override(
    recorded: &str,
    configured_linker: lpm_linker::LinkerMode,
) -> Option<lpm_linker::LinkerMode> {
    if crate::linker_config::read_linker_env()
        .ok()
        .flatten()
        .is_some()
    {
        return None;
    }
    let base = parse_recorded_linker_override_base_line(recorded)?;
    if base != configured_linker {
        return None;
    }
    parse_recorded_linker_line(recorded)
}

pub fn parse_recorded_resolution_mode(content: &str) -> lpm_resolver::ResolutionMode {
    let Some(policy) = parse_release_age_policy_line(content) else {
        return lpm_resolver::ResolutionMode::Highest;
    };
    for part in policy.split('|') {
        if let Some(raw) = part.strip_prefix("mode:")
            && let Ok(mode) = lpm_resolver::ResolutionMode::parse_str(raw)
        {
            return mode;
        }
    }
    lpm_resolver::ResolutionMode::Highest
}

pub fn write_install_hash_with_integrity_platform_and_dependency_engine(
    project_dir: &Path,
    hash: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    dependency_engine_key: &str,
    node_runtime_fingerprint: Option<&str>,
) -> std::io::Result<()> {
    write_install_hash_with_metadata(
        project_dir,
        hash,
        linker_mode,
        object_integrity_policy,
        platform,
        dependency_engine_key,
        InstallHashWriteMetadata {
            lockfile_path: None,
            node_runtime_fingerprint,
            security_analysis_policy:
                crate::source_analysis_config::DEFAULT_SECURITY_ANALYSIS_POLICY,
            sync_noop_proof: None,
            release_age_policy_key: None,
            security_verification_key: None,
            libc_answers_key: None,
            mtime_policy: InstallHashMtimePolicy::StatFromDisk,
        },
    )
}

enum VerifiedFileStampsParse {
    Absent,
    Valid(SyncNoopFileStamp, Option<SyncNoopFileStamp>),
    Malformed,
}

fn parse_verified_file_stamps(content: &str) -> VerifiedFileStampsParse {
    let mut found = None;
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("t:") else {
            continue;
        };
        if found.is_some() {
            return VerifiedFileStampsParse::Malformed;
        }
        found = Some(rest);
    }
    let Some(rest) = found else {
        return VerifiedFileStampsParse::Absent;
    };
    let Some((pkg_raw, lock_raw)) = rest.split_once(':') else {
        return VerifiedFileStampsParse::Malformed;
    };
    let Some(pkg_stamp) = SyncNoopFileStamp::parse_compact(pkg_raw) else {
        return VerifiedFileStampsParse::Malformed;
    };
    let lock_stamp = if lock_raw == "none" {
        None
    } else {
        let Some(stamp) = SyncNoopFileStamp::parse_compact(lock_raw) else {
            return VerifiedFileStampsParse::Malformed;
        };
        Some(stamp)
    };
    VerifiedFileStampsParse::Valid(pkg_stamp, lock_stamp)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallHashMtimePolicy {
    StatFromDisk,
    Verified {
        pkg_stamp: SyncNoopFileStamp,
        lock_stamp: Option<SyncNoopFileStamp>,
    },
    Disable,
}

pub struct KnownInstallHashRuntimeState<'a> {
    pub lockfile_path: &'a Path,
    pub node_runtime_fingerprint: Option<&'a str>,
    pub security_analysis_policy: SecurityAnalysisPolicy,
    pub sync_noop_proof: Option<&'a SyncNoopLockfileProofInput>,
    pub release_age_policy_key: Option<&'a str>,
    pub security_verification_key: Option<&'a str>,
    /// [`lpm_lockfile::Lockfile::libc_answers_key`] for the lockfile the
    /// tree was built from.
    pub libc_answers_key: Option<&'a str>,
}

#[cfg(test)]
pub(crate) fn write_install_hash_with_known_runtime_state(
    project_dir: &Path,
    hash: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    dependency_engine_key: &str,
    runtime_state: KnownInstallHashRuntimeState<'_>,
) -> std::io::Result<()> {
    write_install_hash_with_known_runtime_state_and_mtime_policy(
        project_dir,
        hash,
        linker_mode,
        object_integrity_policy,
        platform,
        dependency_engine_key,
        runtime_state,
        InstallHashMtimePolicy::StatFromDisk,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn write_install_hash_with_known_runtime_state_and_mtime_policy(
    project_dir: &Path,
    hash: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    dependency_engine_key: &str,
    runtime_state: KnownInstallHashRuntimeState<'_>,
    mtime_policy: InstallHashMtimePolicy,
) -> std::io::Result<()> {
    write_install_hash_with_metadata(
        project_dir,
        hash,
        linker_mode,
        object_integrity_policy,
        platform,
        dependency_engine_key,
        InstallHashWriteMetadata {
            lockfile_path: Some(runtime_state.lockfile_path),
            node_runtime_fingerprint: runtime_state.node_runtime_fingerprint,
            security_analysis_policy: runtime_state.security_analysis_policy,
            sync_noop_proof: runtime_state.sync_noop_proof,
            release_age_policy_key: runtime_state.release_age_policy_key,
            security_verification_key: runtime_state.security_verification_key,
            libc_answers_key: runtime_state.libc_answers_key,
            mtime_policy,
        },
    )
}

struct InstallHashWriteMetadata<'a> {
    lockfile_path: Option<&'a Path>,
    node_runtime_fingerprint: Option<&'a str>,
    security_analysis_policy: SecurityAnalysisPolicy,
    sync_noop_proof: Option<&'a SyncNoopLockfileProofInput>,
    release_age_policy_key: Option<&'a str>,
    security_verification_key: Option<&'a str>,
    libc_answers_key: Option<&'a str>,
    mtime_policy: InstallHashMtimePolicy,
}

fn write_install_hash_with_metadata(
    project_dir: &Path,
    hash: &str,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: ObjectIntegrityPolicy,
    platform: &PlatformTuple,
    dependency_engine_key: &str,
    metadata: InstallHashWriteMetadata<'_>,
) -> std::io::Result<()> {
    if metadata
        .node_runtime_fingerprint
        .is_some_and(|value| !is_node_runtime_fingerprint(value))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid Node runtime fingerprint",
        ));
    }
    let (mtime_line, verified_stamps_line) = match metadata.mtime_policy {
        InstallHashMtimePolicy::StatFromDisk => {
            let (pkg_ns, _) = mtime_ns_and_len(&project_dir.join("package.json")).unwrap_or((0, 0));
            let lock_path = metadata.lockfile_path.map_or_else(
                || {
                    std::borrow::Cow::Owned(
                        crate::commands::install::workspace_lockfile::active_lockfile_path(
                            project_dir,
                        ),
                    )
                },
                std::borrow::Cow::Borrowed,
            );
            let (lock_ns, _) = mtime_ns_and_len(&lock_path).unwrap_or((0, 0));
            (format!("m:{pkg_ns}:{lock_ns}"), None)
        }
        InstallHashMtimePolicy::Verified {
            pkg_stamp,
            lock_stamp,
        } => {
            let lock_mtime_ns = lock_stamp.map_or(0, |stamp| stamp.mtime_ns);
            let lock_compact =
                lock_stamp.map_or_else(|| "none".to_string(), SyncNoopFileStamp::format_compact);
            (
                format!("m:{}:{lock_mtime_ns}", pkg_stamp.mtime_ns),
                Some(format!("t:{}:{lock_compact}\n", pkg_stamp.format_compact())),
            )
        }
        InstallHashMtimePolicy::Disable => ("m:stale:stale".to_string(), None),
    };

    let hash_dir = lpm_common::ensure_project_state_dir(project_dir)?;
    let linker_str = linker_mode.as_str();
    let integrity_policy_str = object_integrity_policy.as_str();
    let platform_str = platform_tuple_key(platform);
    let security_analysis_str = metadata.security_analysis_policy.as_str();
    let node_runtime_fingerprint = metadata.node_runtime_fingerprint.unwrap_or("none");
    let bin_shim_format = lpm_linker::BIN_SHIM_FORMAT;
    let store_key_schema = lpm_store::v2::GraphKey::SCHEMA_VERSION;
    let install_script_rules = lpm_security::INSTALL_SCRIPT_RULES;
    let mut content = format!(
        "{hash}\n{mtime_line}\nl:{linker_str}\ni:{integrity_policy_str}\np:{platform_str}\na:{security_analysis_str}\ne:{dependency_engine_key}\nn:{node_runtime_fingerprint}\ns:{bin_shim_format}\nk:{store_key_schema}\nr:{install_script_rules}\nw:{WORKSPACE_LINK_LAYOUT}\ny:{INSTALL_LAYOUT_EPOCH}\n"
    );
    let manifest = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .unwrap_or_default();
    let global_cfg = lpm_cli_config::GlobalConfig::load();
    if crate::linker_config::current_linker_override().is_some()
        && let Ok(configured_linker) = crate::linker_config::resolve_persistent_linker_from_bytes(
            &manifest,
            &global_cfg,
            project_dir,
        )
        && configured_linker != linker_mode
    {
        content.push_str("lo:");
        content.push_str(configured_linker.as_str());
        content.push('\n');
    }
    let strict_hoist_tag = if linker_mode == lpm_linker::LinkerMode::Hoisted {
        "flat"
    } else if crate::linker_config::resolve_effective_strict_hoist_for_linker_from_bytes(
        linker_mode,
        crate::linker_config::current_strict_hoist_override(),
        &manifest,
        &global_cfg,
        project_dir,
    ) {
        "strict"
    } else {
        "fallback"
    };
    content.push_str("h:");
    content.push_str(strict_hoist_tag);
    content.push('\n');
    let import_method = crate::linker_config::resolve_effective_package_import_method(
        project_dir,
        &global_cfg,
        None,
    )
    .map_err(|err| {
        std::io::Error::other(format!("failed to resolve package-import-method: {err}"))
    })?;
    content.push_str("im:");
    content.push_str(import_method.as_str());
    content.push('\n');
    let (vs_rel, vs_id) = current_virtual_store_signature(project_dir, linker_mode);
    content.push_str("vs:");
    content.push_str(&vs_rel);
    content.push(':');
    content.push_str(vs_id.as_deref().unwrap_or("none"));
    content.push('\n');
    content.push_str("u:");
    content.push_str(&crate::unshared_packages::install_record(
        project_dir,
        &manifest,
    ));
    content.push('\n');
    let patch_fp = patched_dependencies_fingerprint(project_dir, &manifest);
    if let Some(patch_fp) = patch_fp.as_deref() {
        content.push_str("pf:");
        content.push_str(patch_fp);
        content.push('\n');
    }
    let store_version_for_stamp = lpm_store::StoreVersion::from_env();
    let tracked_store_for_stamp =
        tracked_virtual_store_dir(project_dir, &content, linker_mode, store_version_for_stamp);
    let project_nm = project_dir.join("node_modules");
    if let Some(dir_stamp) =
        capture_install_dir_stamp(&project_nm, tracked_store_for_stamp.as_deref())
    {
        content.push_str("d:");
        content.push_str(&dir_stamp.format_value());
        content.push('\n');
    }
    if let Some(om_stamp) = capture_ownership_manifest_stamp(project_dir, linker_mode) {
        content.push_str("om:");
        content.push_str(&om_stamp.format_value());
        content.push('\n');
    }
    if let Some(sd_stamp) = capture_install_subdir_stamp(project_dir, &project_nm, Some(&manifest))
    {
        content.push_str("sd:");
        content.push_str(&sd_stamp.format_value());
        content.push('\n');
    }
    if let Some(stamps_line) = verified_stamps_line {
        content.push_str(&stamps_line);
    }
    if let Some(proof_input) = metadata.sync_noop_proof {
        let proof = SyncNoopLockfileProof::from_input(proof_input);
        content.push_str("f:");
        content.push_str(&proof.format_line_value());
        content.push('\n');
    }
    if let Some(release_age_policy_key) = metadata.release_age_policy_key {
        content.push_str("g:");
        content.push_str(release_age_policy_key);
        content.push('\n');
    }
    if let Some(security_verification_key) = metadata.security_verification_key {
        content.push_str("q:");
        content.push_str(security_verification_key);
        content.push('\n');
    }
    if let Some(libc_answers_key) = metadata.libc_answers_key {
        content.push_str("c:");
        content.push_str(libc_answers_key);
        content.push('\n');
    }
    // What a replay of this install (a refresh of its injected copies) must
    // repeat: the store generation and the command's own options.
    content.push_str("v:");
    content.push_str(&lpm_store::StoreVersion::from_env().to_string());
    content.push('\n');
    if let Some(options) = crate::commands::install::running_install_options() {
        content.push_str("o:");
        content.push_str(&options);
        content.push('\n');
    }
    write_state_file_owner_only(&hash_dir.join("install-hash"), content.as_bytes())?;

    // Manage the "needs-slow-path" sentinel.
    //
    // The mtime fast path checks ONLY root package.json + lpm.lock
    // mtimes — fast and correct for projects whose freshness signal
    // doesn't reach into other manifests. For projects with file: /
    // link: deps OR with workspace members, the install-hash also folds
    // in those manifests' contents, and the mtime fast path can't observe
    // their changes. The sentinel bails the fast path to the slow
    // recompute in those cases.
    //
    // The file name is preserved for backward compatibility with older
    // on-disk state; a stale `has-local-sources` is harmless because it
    // only forces a slow freshness recompute until the next install
    // rewrites it.
    //
    // The string-search is conservative: false positives (a string
    // `"file:` appearing in a description or homepage URL, or a
    // `workspaces` field in a non-workspace tool config) bail the
    // fast path → still correct, just slightly slower. False
    // negatives are impossible for the file: / link: case: every
    // such spec is `"<key>": "file:..."` / `"<key>": "link:..."`.
    let sentinel = hash_dir.join("has-local-sources");
    let needs_slow_path = package_json_needs_slow_freshness(&manifest)
        || patch_fp.is_some()
        || has_ancestor_workspace_yaml_or_yarnrc(project_dir)
        || !crate::commands::install::member_copy_folders(project_dir).is_empty();
    if needs_slow_path {
        write_state_file_owner_only(&sentinel, b"")?;
    } else if sentinel.exists() {
        // Project transitioned away from a slow-path-required shape
        // (e.g., a `lpm uninstall` of the only file: dep, or removal
        // of the `workspaces` field). Sweep the sentinel so the fast
        // path can short-circuit on the next run.
        let _ = std::fs::remove_file(&sentinel);
    }
    Ok(())
}

/// Pre-clap argv gate for the top-of-main fast lane.
///
/// Returns `Some(mode)` if the fast lane should attempt the check.
/// Returns `None` if any disqualifying flag or argument is present.
///
/// Recognized install subcommands: "install", "i" (visible_alias), and "ci"
/// (non-JSON only; `lpm ci --json` falls through to emit the full CI envelope).
///
/// Conservative: any unrecognized flag after "install" → fall through to
/// the full pipeline. This guarantees the fast lane never produces wrong
/// results — false negatives (falling through) are safe, false positives
/// (exiting early when we shouldn't) are not.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FastLaneMode {
    pub json: bool,
    pub timing: bool,
    /// What `--frozen-lockfile` or `--no-frozen-lockfile` asked for, else
    /// frozen under CI. A frozen check also makes the checks a frozen
    /// install makes before it resolves.
    pub frozen_lockfile: crate::commands::install::FrozenLockfileMode,
    /// `--no-skills`: the install neither materializes package skills nor
    /// restores managed ones, so their state doesn't decide freshness.
    pub no_skills: bool,
    /// Raw `--min-release-age` argument forwarded to release-age validation.
    pub min_release_age: Option<String>,
    /// Raw `--min-release-age-exclude` arguments forwarded to release-age validation.
    pub min_release_age_exclude: Vec<String>,
    /// Explicit `--resolution-mode <highest|lowest-direct>` override, if passed.
    pub resolution_mode: Option<lpm_resolver::ResolutionMode>,
    /// Raw `--before` argument forwarded to publish-time cutoff validation.
    pub before: Option<String>,
    /// Explicit `--linker <linked|isolated|hoisted>` override, if passed.
    pub linker: Option<lpm_linker::LinkerMode>,
    /// `--no-engine-strict`: skip fatal `engines` mismatches.
    pub no_engine_strict: bool,
    /// `--no-audit-after-install`: explicitly suppress post-install audit.
    pub no_audit_after_install: bool,
}

pub fn argv_qualifies_for_fast_lane() -> Option<FastLaneMode> {
    // Use args_os() to avoid panicking on non-UTF-8 arguments.
    // Any argument that isn't valid UTF-8 causes a conservative bail
    // (fall through to the full pipeline where clap handles it).
    fast_lane_mode_from_argv(&std::env::args_os().collect::<Vec<_>>())
}

fn fast_lane_mode_from_argv(argv: &[std::ffi::OsString]) -> Option<FastLaneMode> {
    if lpm_common::is_lpx_program(argv.first().map(AsRef::as_ref)) {
        return None;
    }
    let args: Vec<&str> = argv
        .iter()
        .skip(1)
        .map(|a| a.to_str())
        .collect::<Option<Vec<_>>>()?;

    fast_lane_mode_from_args(&args)
}

fn fast_lane_mode_from_args(args: &[&str]) -> Option<FastLaneMode> {
    use crate::commands::install::FrozenLockfileMode;

    let mut json = false;
    let mut timing = false;
    let mut frozen_lockfile = None;
    let mut prefer_offline: Option<bool> = None;
    let mut no_skills = false;
    let mut min_release_age: Option<String> = None;
    let mut min_release_age_exclude: Vec<String> = Vec::new();
    let mut resolution_mode: Option<lpm_resolver::ResolutionMode> = None;
    let mut before: Option<String> = None;
    let mut linker: Option<lpm_linker::LinkerMode> = None;
    let mut policy_seen = false;
    let mut no_engine_strict = false;
    let mut no_audit_after_install = false;
    let mut found_install = false;
    let mut is_ci = false;
    // clap refuses a non-repeatable flag given twice on one side of `install`,
    // so the fast lane must not answer for it.
    let mut seen: Vec<&str> = Vec::with_capacity(args.len());

    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if found_install {
            if let Some(value) = arg.strip_prefix("--policy=") {
                if policy_seen
                    || crate::script_policy_config::ScriptPolicy::parse(value).ok()
                        != Some(crate::script_policy_config::ScriptPolicy::Deny)
                {
                    return None;
                }
                policy_seen = true;
                i += 1;
                continue;
            }
            if arg == "--policy" {
                if policy_seen {
                    return None;
                }
                let value = *args.get(i + 1)?;
                if value.starts_with('-')
                    || crate::script_policy_config::ScriptPolicy::parse(value).ok()
                        != Some(crate::script_policy_config::ScriptPolicy::Deny)
                {
                    return None;
                }
                policy_seen = true;
                i += 2;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--min-release-age=") {
                if min_release_age.is_some() {
                    return None;
                }
                min_release_age = Some(value.to_string());
                i += 1;
                continue;
            }
            if arg == "--min-release-age" {
                if min_release_age.is_some() {
                    return None;
                }
                let value = *args.get(i + 1)?;
                if value.starts_with('-') {
                    return None;
                }
                min_release_age = Some(value.to_string());
                i += 2;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--min-release-age-exclude=") {
                min_release_age_exclude.push(value.to_string());
                i += 1;
                continue;
            }
            if arg == "--min-release-age-exclude" {
                let value = *args.get(i + 1)?;
                if value.starts_with('-') {
                    return None;
                }
                min_release_age_exclude.push(value.to_string());
                i += 2;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--resolution-mode=") {
                if resolution_mode.is_some() {
                    return None;
                }
                resolution_mode = Some(lpm_resolver::ResolutionMode::parse_str(value).ok()?);
                i += 1;
                continue;
            }
            if arg == "--resolution-mode" {
                if resolution_mode.is_some() {
                    return None;
                }
                let value = *args.get(i + 1)?;
                if value.starts_with('-') {
                    return None;
                }
                resolution_mode = Some(lpm_resolver::ResolutionMode::parse_str(value).ok()?);
                i += 2;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--before=") {
                if before.is_some() {
                    return None;
                }
                before = Some(value.to_string());
                i += 1;
                continue;
            }
            if arg == "--before" {
                if before.is_some() {
                    return None;
                }
                let value = *args.get(i + 1)?;
                if value.starts_with('-') {
                    return None;
                }
                before = Some(value.to_string());
                i += 2;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--linker=") {
                if linker.is_some() {
                    return None;
                }
                linker = Some(lpm_linker::LinkerMode::parse_str(value).ok()?);
                i += 1;
                continue;
            }
            if arg == "--linker" {
                if linker.is_some() {
                    return None;
                }
                let value = *args.get(i + 1)?;
                if value.starts_with('-') {
                    return None;
                }
                linker = Some(lpm_linker::LinkerMode::parse_str(value).ok()?);
                i += 2;
                continue;
            }
        }
        if arg.starts_with('-') {
            if seen.contains(&arg) {
                return None;
            }
            seen.push(arg);
        }
        match arg {
            "--json" => json = true,
            "--timing" if found_install && !is_ci => timing = true,

            // Global flags that change registry/auth behavior → disqualify.
            // --token and --registry take a value: disqualify on the flag itself.
            "--token" | "--registry" => return None,
            _ if arg.starts_with("--token=") || arg.starts_with("--registry=") => return None,
            "--insecure" => return None,

            // Harmless global flags — skip. `-v` is clap's `--version`, not
            // this.
            "--verbose" => {}

            // The subcommand itself
            "install" | "i" if !found_install => {
                found_install = true;
                seen.clear();
            }
            "ci" if !found_install => {
                found_install = true;
                is_ci = true;
                frozen_lockfile = Some(FrozenLockfileMode::Always);
                seen.clear();
            }

            // Flags the check honours. Both frozen flags at once are left to
            // clap to refuse.
            "--frozen-lockfile" | "--no-frozen-lockfile" if found_install && !is_ci => {
                let mode = if arg == "--frozen-lockfile" {
                    FrozenLockfileMode::Always
                } else {
                    FrozenLockfileMode::Never
                };
                if frozen_lockfile
                    .replace(mode)
                    .is_some_and(|earlier| earlier != mode)
                {
                    return None;
                }
            }
            "--prefer-offline" | "--no-prefer-offline" if found_install => {
                let mode = arg == "--prefer-offline";
                if prefer_offline
                    .replace(mode)
                    .is_some_and(|earlier| earlier != mode)
                {
                    return None;
                }
            }
            "--no-skills" if found_install => no_skills = true,
            "--no-engine-strict" if found_install => no_engine_strict = true,
            // An up-to-date install has no security summary to leave out;
            // `--no-audit-after-install` explicitly suppresses post-install audit.
            "--no-security-summary" if found_install => {}
            "--no-audit-after-install" if found_install => no_audit_after_install = true,

            // Install-specific flags that disqualify the fast lane.
            // ANY of these means semantics differ from a bare `lpm install`.
            "--force" | "--offline" | "--filter" | "-w" | "--workspace-root"
            | "--fail-if-no-match" | "--allow-new" | "--exact" | "--tilde" | "--save-prefix"
            | "-D" | "--save-dev" | "--auto-build"
                if found_install =>
            {
                return None;
            }

            // Value-taking install flags (--linker <val>, --filter <val>, etc.)
            // already handled above — the flag itself disqualifies.

            // Any non-flag argument after "install" = positional package arg
            _ if found_install && !arg.starts_with('-') => return None,

            // Unknown flag after install — bail conservatively
            _ if found_install && arg.starts_with('-') => return None,

            // Something before "install" we don't recognize → not our command
            _ if !found_install => return None,

            _ => return None,
        }
        i += 1;
    }

    if is_ci && json {
        return None;
    }

    found_install.then_some(FastLaneMode {
        json,
        timing,
        frozen_lockfile: frozen_lockfile.unwrap_or_default(),
        no_skills,
        min_release_age,
        min_release_age_exclude,
        resolution_mode,
        before,
        linker,
        no_engine_strict,
        no_audit_after_install,
    })
}

pub fn ci_env_is_truthy() -> bool {
    ["CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI"]
        .iter()
        .any(|key| {
            std::env::var(key).is_ok_and(|value| {
                let trimmed = value.trim();
                !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false")
            })
        })
}

/// Conservative check for whether a package.json defines workspaces.
///
/// Uses raw string search to avoid JSON parsing overhead on the fast lane.
/// May produce false positives (e.g., `"workspaces"` in a description field),
/// which is safe — the fast lane falls through to the full pipeline.
/// False negatives are impossible — every workspace root package.json must
/// have `"workspaces"` as a JSON key.
pub fn is_likely_workspace_root(project_dir: &Path) -> bool {
    let pkg_json = project_dir.join("package.json");
    match lpm_common::read_text_file_capped(&pkg_json, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(content) => is_workspace_root_content(&content),
        Err(_) => false,
    }
}

/// Same as [`is_likely_workspace_root`] but takes pre-read content.
/// lets the top-of-main fast lane amortize a single
/// `package.json` read across the workspace check and the install-state
/// check.
pub fn is_workspace_root_content(pkg_content: &str) -> bool {
    pkg_content.contains("\"workspaces\"")
}

pub const OMIT_INSTALL_STATE_FILENAME: &str = "install-omit-state.json";
pub const INSTALL_LIFECYCLE_ACTIVE_ENV: &str = "LPM_INTERNAL_INSTALL_LIFECYCLE";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OmitInstallState {
    #[serde(default)]
    pub install_hash: String,
    pub omit_dev: bool,
    pub omit_optional: bool,
    pub has_node_modules: bool,
    #[serde(default)]
    pub linker: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linker_override_base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict_hoist: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_store: Option<String>,
    #[serde(default)]
    pub store_version: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_verification_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_ownership_manifest: Option<bool>,
}

pub fn current_platform_key() -> String {
    let p = lpm_store::v2::PlatformTuple::current();
    format!("{}/{}/{}", p.os, p.cpu, p.libc.as_deref().unwrap_or("none"))
}

pub fn omit_install_state_path(project_dir: &Path) -> std::path::PathBuf {
    project_dir.join(".lpm").join(OMIT_INSTALL_STATE_FILENAME)
}

#[allow(clippy::too_many_arguments)]
pub fn record_omit_install_state(
    project_dir: &Path,
    omit_policy: crate::commands::install::InstallOmitPolicy,
    linker_mode: lpm_linker::LinkerMode,
    object_integrity_policy: lpm_store::v2::ObjectIntegrityPolicy,
    security_analysis_policy: lpm_store::SecurityAnalysisPolicy,
    resolution_mode: lpm_resolver::ResolutionMode,
    security_verification_key: Option<&str>,
) {
    let Ok(pkg_content) = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) else {
        return;
    };
    let lock_content =
        crate::commands::install::workspace_lockfile::active_lockfile_content(project_dir);
    let store_version = lpm_store::StoreVersion::from_env();
    let install_hash = compute_project_install_fingerprint(
        project_dir,
        &pkg_content,
        &lock_content,
        linker_mode,
        object_integrity_policy,
        security_analysis_policy,
        store_version,
    );
    let patch_fingerprint = patched_dependencies_fingerprint(project_dir, &pkg_content);
    let global_cfg = lpm_cli_config::GlobalConfig::load();
    let linker_override_base = crate::linker_config::current_linker_override()
        .is_some()
        .then(|| {
            crate::linker_config::resolve_persistent_linker_from_bytes(
                &pkg_content,
                &global_cfg,
                project_dir,
            )
            .ok()
            .filter(|&configured| configured != linker_mode)
            .map(|configured| configured.as_str().to_string())
        })
        .flatten();
    let strict_hoist = Some(
        crate::linker_config::resolve_effective_strict_hoist_for_linker_from_bytes(
            linker_mode,
            crate::linker_config::current_strict_hoist_override(),
            &pkg_content,
            &global_cfg,
            project_dir,
        ),
    );
    let virtual_store =
        crate::linker_config::resolve_effective_virtual_store_for_linker_from_bytes(
            linker_mode,
            crate::linker_config::current_virtual_store_override(),
            &pkg_content,
            &global_cfg,
            project_dir,
        )
        .ok()
        .map(|mode| mode.as_str().to_string());
    let state = OmitInstallState {
        install_hash,
        omit_dev: omit_policy.dev,
        omit_optional: omit_policy.optional,
        has_node_modules: project_dir.join("node_modules").is_dir(),
        linker: linker_mode.as_str().to_string(),
        linker_override_base,
        strict_hoist,
        virtual_store,
        store_version: store_version.to_string(),
        platform: current_platform_key(),
        resolution_mode: crate::resolution_mode_config::lockfile_resolution_mode(resolution_mode)
            .map(str::to_string),
        security_verification_key: security_verification_key.map(str::to_string),
        patch_fingerprint,
        has_ownership_manifest: Some(project_has_ownership_manifest(project_dir)),
    };
    if let Ok(bytes) = serde_json::to_vec(&state) {
        let path = omit_install_state_path(project_dir);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = lpm_common::write_file_atomic_with_options(
            &path,
            &bytes,
            lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
        );
    }
}

pub fn remove_omit_install_state(project_dir: &Path) {
    lpm_common::remove_project_state_file_nofollow(project_dir, OMIT_INSTALL_STATE_FILENAME);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pnpm_workspace_yaml_declares_a_workspace_only_with_packages() {
        let root = tempfile::tempdir().unwrap();
        let member = root.path().join("apps/web");
        std::fs::create_dir_all(&member).unwrap();
        assert!(!pnpm_workspace_declares_packages(root.path()));

        let yaml = root.path().join("pnpm-workspace.yaml");
        std::fs::write(&yaml, "allowBuilds:\n  esbuild: true\n").unwrap();
        assert!(
            !pnpm_workspace_declares_packages(root.path()),
            "settings only"
        );

        std::fs::write(
            &yaml,
            "packages:\n  - apps/*\nallowBuilds:\n  esbuild: true\n",
        )
        .unwrap();
        assert!(pnpm_workspace_declares_packages(root.path()));
        assert!(
            pnpm_workspace_declares_packages(&member),
            "found from a member"
        );

        std::fs::write(&yaml, "packages: [unterminated\n").unwrap();
        assert!(
            pnpm_workspace_declares_packages(root.path()),
            "an unreadable file is left to workspace discovery to report"
        );
    }
    use std::fs;
    use tempfile::TempDir;

    struct IsolatedTestHome {
        _env: crate::test_env::ScopedEnv,
        _dir: TempDir,
    }

    fn scoped_home_for(_path: &Path) -> IsolatedTestHome {
        let dir = TempDir::new().unwrap();
        let env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(dir.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_SECURITY_POLICY_PATH", None),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            ("LPM_LINKER", None),
            (lpm_store::StoreVersion::ENV_VAR, None),
            (lpm_store::v2::ENV_V2_OBJECT_INTEGRITY, None),
        ]);
        IsolatedTestHome {
            _env: env,
            _dir: dir,
        }
    }

    fn write_test_lockfile(project_dir: &Path) -> std::sync::Arc<String> {
        lpm_lockfile::Lockfile::default()
            .write_all(&project_dir.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
        crate::commands::install::workspace_lockfile::active_lockfile_content(project_dir)
    }

    /// An install-hash file with `hash` and nothing else this release needs
    /// to trust it, as one from the slow path's point of view.
    fn current_hash_file(hash: &str) -> String {
        format!(
            "{hash}\ns:{}\nk:{}\nr:{}\nw:{WORKSPACE_LINK_LAYOUT}\ny:{INSTALL_LAYOUT_EPOCH}\nh:fallback\nvs:.:none\nu:project:none\n",
            lpm_linker::BIN_SHIM_FORMAT,
            lpm_store::v2::GraphKey::SCHEMA_VERSION,
            lpm_security::INSTALL_SCRIPT_RULES
        )
    }

    fn setup_up_to_date_project() -> TempDir {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        fs::write(p.join("package.json"), r#"{"dependencies":{"a":"^1.0.0"}}"#).unwrap();
        let lock = write_test_lockfile(p);
        fs::create_dir_all(p.join("node_modules")).unwrap();
        fs::create_dir_all(p.join(".lpm")).unwrap();
        let hash =
            compute_install_hash(&fs::read_to_string(p.join("package.json")).unwrap(), &lock);
        fs::write(
            p.join(".lpm").join("install-hash"),
            current_hash_file(&hash),
        )
        .unwrap();
        dir
    }

    #[test]
    fn fast_lane_leaves_packages_run_through_lpx_alone() {
        for program in ["lpx", "/usr/local/bin/lpx", "lpx.exe"] {
            for package in ["install", "i", "ci"] {
                assert_eq!(
                    fast_lane_mode_from_argv(&[program.into(), package.into()]),
                    None,
                    "{program} {package}"
                );
            }
        }
        assert!(fast_lane_mode_from_argv(&["lpm".into(), "install".into()]).is_some());
    }

    #[test]
    fn fast_lane_mode_from_args_accepts_timing_after_install() {
        assert_eq!(
            fast_lane_mode_from_args(&["--json", "install", "--timing"]),
            Some(FastLaneMode {
                json: true,
                timing: true,
                frozen_lockfile: crate::commands::install::FrozenLockfileMode::Auto,
                no_skills: false,
                min_release_age: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode: None,
                before: None,
                linker: None,
                no_engine_strict: false,
                no_audit_after_install: false,
            })
        );
    }

    #[test]
    fn fast_lane_mode_from_args_accepts_linker_no_audit_and_no_engine_strict() {
        use crate::commands::install::FrozenLockfileMode;

        assert_eq!(
            fast_lane_mode_from_args(&[
                "install",
                "--no-audit-after-install",
                "--no-engine-strict",
                "--linker",
                "hoisted",
            ]),
            Some(FastLaneMode {
                json: false,
                timing: false,
                frozen_lockfile: FrozenLockfileMode::Auto,
                no_skills: false,
                min_release_age: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode: None,
                before: None,
                linker: Some(lpm_linker::LinkerMode::Hoisted),
                no_engine_strict: true,
                no_audit_after_install: true,
            })
        );
        assert_eq!(
            fast_lane_mode_from_args(&["ci", "--linker=isolated", "--no-audit-after-install"]),
            Some(FastLaneMode {
                json: false,
                timing: false,
                frozen_lockfile: FrozenLockfileMode::Always,
                no_skills: false,
                min_release_age: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode: None,
                before: None,
                linker: Some(lpm_linker::LinkerMode::Isolated),
                no_engine_strict: false,
                no_audit_after_install: true,
            })
        );
        for rejected in [
            &["--linker=hoisted", "install"][..],
            &["install", "--linker"][..],
            &["install", "--linker", "--json"][..],
            &["install", "--linker=bogus"][..],
            &["install", "--linker", "hoisted", "--linker=isolated"][..],
            &[
                "install",
                "--no-audit-after-install",
                "--no-audit-after-install",
            ][..],
        ] {
            assert_eq!(
                fast_lane_mode_from_args(rejected),
                None,
                "rejected args should fall back to clap: {rejected:?}"
            );
        }
    }

    #[test]
    fn fast_lane_mode_from_args_accepts_policy_deny_and_rejects_other_policies() {
        use crate::commands::install::FrozenLockfileMode;

        assert_eq!(
            fast_lane_mode_from_args(&[
                "install",
                "--policy=deny",
                "--no-engine-strict",
                "--no-security-summary",
                "--no-skills",
                "--json",
            ]),
            Some(FastLaneMode {
                json: true,
                timing: false,
                frozen_lockfile: FrozenLockfileMode::Auto,
                no_skills: true,
                min_release_age: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode: None,
                before: None,
                linker: None,
                no_engine_strict: true,
                no_audit_after_install: false,
            })
        );
        assert_eq!(
            fast_lane_mode_from_args(&["ci", "--policy", "deny"]),
            Some(FastLaneMode {
                json: false,
                timing: false,
                frozen_lockfile: FrozenLockfileMode::Always,
                no_skills: false,
                min_release_age: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode: None,
                before: None,
                linker: None,
                no_engine_strict: false,
                no_audit_after_install: false,
            })
        );
        for rejected in [
            &["--policy=deny", "install"][..],
            &["install", "--policy"][..],
            &["install", "--policy", "--json"][..],
            &["install", "--policy=allow"][..],
            &["install", "--policy", "triage"][..],
            &["install", "--policy=bogus"][..],
            &["install", "--policy=deny", "--policy=deny"][..],
            &["install", "--policy", "deny", "--policy=deny"][..],
            &["install", "--policy=deny", "--yolo"][..],
            &["install", "--policy=deny", "--triage"][..],
        ] {
            assert_eq!(
                fast_lane_mode_from_args(rejected),
                None,
                "rejected policy args should fall back to full pipeline: {rejected:?}"
            );
        }
    }

    #[test]
    fn fast_lane_mode_from_args_handles_min_release_age_and_excludes() {
        use crate::commands::install::FrozenLockfileMode;

        assert_eq!(
            fast_lane_mode_from_args(&[
                "install",
                "--min-release-age=7d",
                "--min-release-age-exclude=lodash",
                "--min-release-age-exclude",
                "@types/*",
            ]),
            Some(FastLaneMode {
                json: false,
                timing: false,
                frozen_lockfile: FrozenLockfileMode::Auto,
                no_skills: false,
                min_release_age: Some("7d".to_string()),
                min_release_age_exclude: vec!["lodash".to_string(), "@types/*".to_string()],
                resolution_mode: None,
                before: None,
                linker: None,
                no_engine_strict: false,
                no_audit_after_install: false,
            })
        );
        assert_eq!(
            fast_lane_mode_from_args(&["ci", "--min-release-age", "3d"]),
            Some(FastLaneMode {
                json: false,
                timing: false,
                frozen_lockfile: FrozenLockfileMode::Always,
                no_skills: false,
                min_release_age: Some("3d".to_string()),
                min_release_age_exclude: Vec::new(),
                resolution_mode: None,
                before: None,
                linker: None,
                no_engine_strict: false,
                no_audit_after_install: false,
            })
        );
        // Duplicate --min-release-age, missing values, or flag before subcommand bail to clap.
        for rejected in [
            &["--min-release-age=7d", "install"][..],
            &["install", "--min-release-age"][..],
            &["install", "--min-release-age", "--json"][..],
            &["install", "--min-release-age=7d", "--min-release-age=3d"][..],
            &["install", "--min-release-age", "7d", "--min-release-age=3d"][..],
            &["install", "--min-release-age-exclude"][..],
            &["install", "--min-release-age-exclude", "--no-skills"][..],
            &["install", "--min-release-age=7d", "--allow-new"][..],
        ] {
            assert_eq!(fast_lane_mode_from_args(rejected), None, "{rejected:?}");
        }
    }

    #[test]
    fn fast_lane_mode_from_args_handles_resolution_mode_flag() {
        use crate::commands::install::FrozenLockfileMode;

        assert_eq!(
            fast_lane_mode_from_args(&["install", "--resolution-mode=lowest-direct"]),
            Some(FastLaneMode {
                json: false,
                timing: false,
                frozen_lockfile: FrozenLockfileMode::Auto,
                no_skills: false,
                min_release_age: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode: Some(lpm_resolver::ResolutionMode::LowestDirect),
                before: None,
                linker: None,
                no_engine_strict: false,
                no_audit_after_install: false,
            })
        );
        assert_eq!(
            fast_lane_mode_from_args(&["ci", "--resolution-mode", "highest"]),
            Some(FastLaneMode {
                json: false,
                timing: false,
                frozen_lockfile: FrozenLockfileMode::Always,
                no_skills: false,
                min_release_age: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode: Some(lpm_resolver::ResolutionMode::Highest),
                before: None,
                linker: None,
                no_engine_strict: false,
                no_audit_after_install: false,
            })
        );
        for rejected in [
            &["--resolution-mode=lowest-direct", "install"][..],
            &["install", "--resolution-mode"][..],
            &["install", "--resolution-mode", "--json"][..],
            &["install", "--resolution-mode=bogus"][..],
            &["install", "--resolution-mode=time-based"][..],
            &[
                "install",
                "--resolution-mode=highest",
                "--resolution-mode=lowest-direct",
            ][..],
        ] {
            assert_eq!(fast_lane_mode_from_args(rejected), None, "{rejected:?}");
        }
    }

    #[test]
    fn fast_lane_mode_from_args_handles_before_flag() {
        use crate::commands::install::FrozenLockfileMode;

        assert_eq!(
            fast_lane_mode_from_args(&["install", "--before=2026-01-01"]),
            Some(FastLaneMode {
                json: false,
                timing: false,
                frozen_lockfile: FrozenLockfileMode::Auto,
                no_skills: false,
                min_release_age: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode: None,
                before: Some("2026-01-01".to_string()),
                linker: None,
                no_engine_strict: false,
                no_audit_after_install: false,
            })
        );
        assert_eq!(
            fast_lane_mode_from_args(&["ci", "--before", "2026-01-01T12:00:00Z"]),
            Some(FastLaneMode {
                json: false,
                timing: false,
                frozen_lockfile: FrozenLockfileMode::Always,
                no_skills: false,
                min_release_age: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode: None,
                before: Some("2026-01-01T12:00:00Z".to_string()),
                linker: None,
                no_engine_strict: false,
                no_audit_after_install: false,
            })
        );
        for rejected in [
            &["--before=2026-01-01", "install"][..],
            &["install", "--before"][..],
            &["install", "--before", "--json"][..],
            &["install", "--before=2026-01-01", "--before=2026-02-01"][..],
            &["install", "--before", "2026-01-01", "--before=2026-02-01"][..],
        ] {
            assert_eq!(fast_lane_mode_from_args(rejected), None, "{rejected:?}");
        }
    }

    #[test]
    fn fast_lane_mode_from_args_carries_the_frozen_lockfile_and_skills_flags() {
        use crate::commands::install::FrozenLockfileMode;

        let mode = |args: &[&str]| {
            fast_lane_mode_from_args(args).map(|mode| (mode.frozen_lockfile, mode.no_skills))
        };
        assert_eq!(
            mode(&["install", "--frozen-lockfile"]),
            Some((FrozenLockfileMode::Always, false))
        );
        assert_eq!(
            mode(&[
                "i",
                "--no-frozen-lockfile",
                "--no-skills",
                "--no-security-summary"
            ]),
            Some((FrozenLockfileMode::Never, true))
        );
        assert_eq!(
            mode(&["install", "--frozen-lockfile", "--no-frozen-lockfile"]),
            None
        );
        assert_eq!(mode(&["--frozen-lockfile", "install"]), None);
    }

    #[test]
    fn fast_lane_mode_from_args_leaves_a_repeated_flag_to_clap() {
        for args in [
            &["--json", "--json", "install"][..],
            &["--verbose", "--verbose", "install"][..],
            &["install", "--timing", "--timing"][..],
            &["install", "--frozen-lockfile", "--frozen-lockfile"][..],
            &["install", "--no-skills", "--no-skills"][..],
            &["install", "--no-security-summary", "--no-security-summary"][..],
        ] {
            assert_eq!(fast_lane_mode_from_args(args), None, "{args:?}");
        }
    }

    #[test]
    fn fast_lane_mode_from_args_accepts_a_global_flag_given_on_both_sides_of_install() {
        for args in [
            &["--json", "install", "--json"][..],
            &["--verbose", "install", "--verbose"][..],
        ] {
            assert!(fast_lane_mode_from_args(args).is_some(), "{args:?}");
        }
    }

    #[test]
    fn fast_lane_mode_from_args_leaves_the_version_flag_to_clap() {
        assert_eq!(fast_lane_mode_from_args(&["-v", "install"]), None);
        assert_eq!(fast_lane_mode_from_args(&["install", "-v"]), None);
    }

    #[test]
    fn fast_lane_mode_from_args_rejects_timing_before_install() {
        assert_eq!(fast_lane_mode_from_args(&["--timing", "install"]), None);
    }

    #[test]
    fn up_to_date_returns_true() {
        let dir = setup_up_to_date_project();
        let _home = scoped_home_for(dir.path());
        let state = check_install_state(dir.path());
        assert!(state.up_to_date);
        assert!(state.hash.is_some());
    }

    #[test]
    fn missing_lockfile_returns_false_with_hash() {
        let dir = setup_up_to_date_project();
        let _home = scoped_home_for(dir.path());
        fs::remove_file(dir.path().join("lpm.lock")).unwrap();
        let state = check_install_state(dir.path());
        assert!(!state.up_to_date);
        // Hash is still computed (with empty lock content)
        assert!(state.hash.is_some());
    }

    #[test]
    fn missing_node_modules_returns_false() {
        let dir = setup_up_to_date_project();
        let _home = scoped_home_for(dir.path());
        fs::remove_dir_all(dir.path().join("node_modules")).unwrap();
        let state = check_install_state(dir.path());
        assert!(!state.up_to_date);
        assert!(state.hash.is_some());
    }

    #[test]
    fn changed_package_json_returns_false() {
        let dir = setup_up_to_date_project();
        let _home = scoped_home_for(dir.path());
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"b":"^2.0.0"}}"#,
        )
        .unwrap();
        let state = check_install_state(dir.path());
        assert!(!state.up_to_date);
        assert!(state.hash.is_some());
    }

    #[test]
    fn missing_package_json_returns_no_hash() {
        let dir = TempDir::new().unwrap();
        let _home = scoped_home_for(dir.path());
        let state = check_install_state(dir.path());
        assert!(!state.up_to_date);
        assert!(state.hash.is_none());
    }

    #[test]
    fn syntactically_invalid_json_returns_not_up_to_date() {
        // A malformed package.json with a forged matching install-hash must not
        // exit the fast lane with "success: true".
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let bad_json = "this is not valid json {{{";
        let lock = "lock-content";
        fs::write(p.join("package.json"), bad_json).unwrap();
        fs::write(p.join("lpm.lock"), lock).unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        fs::create_dir_all(p.join(".lpm")).unwrap();
        let hash = compute_install_hash(bad_json, lock);
        fs::write(p.join(".lpm").join("install-hash"), &hash).unwrap();

        let state = check_install_state(p);
        assert!(!state.up_to_date, "invalid JSON must not be up to date");
        // hash is Some because the file exists and is readable — dev.rs
        // needs this to trigger auto-install (which surfaces the error).
        assert!(state.hash.is_some(), "readable file should produce a hash");
    }

    #[test]
    fn semantically_invalid_lpm_config_returns_not_up_to_date() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let bad_shape = r#"{"lpm":{"catalogMode":"sometimes"}}"#;
        let lock = "lock-content";
        fs::write(p.join("package.json"), bad_shape).unwrap();
        fs::write(p.join("lpm.lock"), lock).unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        fs::create_dir_all(p.join(".lpm")).unwrap();
        let hash = compute_install_hash(bad_shape, lock);
        fs::write(p.join(".lpm").join("install-hash"), &hash).unwrap();

        let state = check_install_state(p);
        assert!(
            !state.up_to_date,
            "semantically invalid lpm config must not be up to date"
        );
        assert!(
            state.hash.is_some(),
            "readable file should still produce a hash for dev.rs"
        );
    }

    #[test]
    fn pnpm_workspace_yaml_change_invalidates_matching_mtime_state() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg = r#"{"dependencies":{"is-positive":"catalog:"}}"#;
        let lock = "lock-content";
        fs::write(p.join("package.json"), pkg).unwrap();
        fs::write(p.join("lpm.lock"), lock).unwrap();
        fs::write(
            p.join("pnpm-workspace.yaml"),
            "packages:\n  - \"packages/*\"\ncatalog:\n  is-positive: ^1.0.0\n",
        )
        .unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        fs::create_dir_all(p.join(".lpm")).unwrap();

        let hash = compute_install_hash_v6(
            pkg,
            lock,
            &collect_file_link_manifest_bytes(p, pkg, lpm_store::StoreVersion::from_env()),
            lpm_linker::LinkerMode::default(),
        );
        let content = format!(
            "{hash}\nm:{}:{}\nl:{}\n",
            mtime_ns(&p.join("package.json")).unwrap(),
            mtime_ns(&p.join("lpm.lock")).unwrap(),
            lpm_linker::LinkerMode::default().as_str()
        );
        fs::write(p.join(".lpm").join("install-hash"), content).unwrap();

        fs::write(
            p.join("pnpm-workspace.yaml"),
            "packages:\n  - \"packages/*\"\ncatalog:\n  is-positive: ^2.0.0\n",
        )
        .unwrap();

        let state = check_install_state(p);
        assert!(
            !state.up_to_date,
            "pnpm-workspace.yaml drift must force the install pipeline"
        );
    }

    #[test]
    fn hash_is_deterministic() {
        let h1 = compute_install_hash("pkg1", "lock1");
        let h2 = compute_install_hash("pkg1", "lock1");
        assert_eq!(h1, h2);
    }

    #[test]
    fn hash_differs_with_different_content() {
        let h1 = compute_install_hash("pkg1", "lock1");
        let h2 = compute_install_hash("pkg2", "lock1");
        let h3 = compute_install_hash("pkg1", "lock2");
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);
    }

    #[test]
    fn domain_separator_prevents_collision() {
        // "ab" + "\0" + "cd" != "a" + "\0" + "bcd"
        let h1 = compute_install_hash("ab", "cd");
        let h2 = compute_install_hash("a", "bcd");
        assert_ne!(h1, h2);
    }

    #[test]
    fn install_hash_ignores_scripts_no_install_step_reads_and_formatting() {
        let hash = |manifest: &str| compute_install_hash(manifest, "lock");
        let base = hash(r#"{"name":"app","dependencies":{"a":"1.0.0"}}"#);

        for same in [
            r#"{"name":"app","dependencies":{"a":"1.0.0"},"scripts":{"dev":"vite"}}"#,
            "\u{feff}{\n  \"name\": \"app\",\n  \"dependencies\": { \"a\": \"1.0.0\" },\n  \"scripts\": {}\n}\n",
        ] {
            assert_eq!(hash(same), base, "{same}");
        }
        for different in [
            r#"{"name":"app","dependencies":{"a":"1.0.1"}}"#,
            r#"{"name":"app","dependencies":{"a":"1.0.0"},"scripts":{"postinstall":"node x"}}"#,
            r#"{"name":"app","dependencies":{"a":"1.0.0"},"scripts":{"pnpm:devPreinstall":"x"}}"#,
            r#"{"name":"app","dependencies":{"a":"1.0.0"},"scripts":"not an object"}"#,
            r#"{"dependencies":{"a":"1.0.0"},"name":"app"}"#,
        ] {
            assert_ne!(hash(different), base, "{different}");
        }
    }

    #[test]
    fn install_hash_reads_every_script_an_install_step_runs_or_blocks() {
        let hash = |manifest: String| compute_install_hash(&manifest, "lock");
        let base = hash(r#"{"name":"app"}"#.to_string());
        let phases = crate::commands::root_lifecycle::install_lifecycle_scripts()
            .chain(lpm_security::EXECUTED_INSTALL_PHASES.iter().copied())
            .chain([
                "preuninstall",
                "uninstall",
                "postuninstall",
                "prepublishOnly",
            ]);
        for phase in phases {
            assert_ne!(
                hash(format!(
                    r#"{{"name":"app","scripts":{{"{phase}":"node x"}}}}"#
                )),
                base,
                "{phase}"
            );
        }
    }

    #[test]
    fn local_dependency_manifests_count_whether_or_not_the_manifest_starts_with_a_byte_order_mark()
    {
        let dir = TempDir::new().unwrap();
        let local = dir.path().join("local");
        fs::create_dir_all(&local).unwrap();
        fs::write(
            local.join("package.json"),
            r#"{"name":"local","version":"1.0.0","dependencies":{"a":"1.0.0"}}"#,
        )
        .unwrap();
        let manifest = r#"{"name":"app","dependencies":{"local":"file:./local"}}"#;

        let plain = collect_file_link_manifest_bytes(
            dir.path(),
            manifest,
            lpm_store::StoreVersion::from_env(),
        );
        let marked = collect_file_link_manifest_bytes(
            dir.path(),
            &format!("\u{feff}{manifest}"),
            lpm_store::StoreVersion::from_env(),
        );

        assert!(!plain.is_empty());
        assert_eq!(marked, plain);
    }

    #[test]
    fn manifest_for_install_hash_ignores_the_dependency_skills_policy() {
        let without = br#"{"name":"app","dependencies":{"a":"1.0.0"}}"#;
        let with_policy =
            br##"{"name":"app","dependencies":{"a":"1.0.0"},"lpm":{"skills":{"allow":["#a"]}}}"##;
        let with_other_lpm =
            br##"{"name":"app","dependencies":{"a":"1.0.0"},"lpm":{"skills":{"allow":["#a"]},"linker":"hoisted"}}"##;

        assert_eq!(
            manifest_for_install_hash(without),
            manifest_for_install_hash(with_policy)
        );
        assert_ne!(
            manifest_for_install_hash(without),
            manifest_for_install_hash(with_other_lpm)
        );
        assert_eq!(
            manifest_for_install_hash(br#"{"name":"app","lpm":{}}"#).as_ref(),
            br#"{"name":"app","lpm":{}}"#
        );
    }

    #[test]
    fn manifest_for_install_hash_reads_non_json_content_as_written() {
        for content in [
            &b"packages:\n  - packages/*\n"[..],
            b"[1, 2]",
            b"\0not json",
        ] {
            assert_eq!(manifest_for_install_hash(content).as_ref(), content);
        }
    }

    #[test]
    fn schema_tag_is_baked_into_hash() {
        // Pin the hash of known inputs against the current schema tag so
        // that any accidental change to `INSTALL_HASH_SCHEMA_TAG` — or
        // removal of the `hasher.update(tag)` line — makes this test
        // fail loudly. The expected value below was computed from
        //   SHA256("lpm-install-hash-v8\x00" || "pkg" || "\x00" || "lock"
        //          || "\x00" || "\x00" || "isolated" || "\x00" || "source"
        //          || "\x00" || "linux/x64/glibc")
        // at the time the schema was bumped to v8.
        //
        // note: `compute_install_hash` now defaults
        // to `LinkerMode::default()` which flipped to Hoisted in 4f.
        // To keep this test schema-pinned (not coupled to whichever
        // linker or integrity policy is the default), call
        // `compute_install_hash_v8` explicitly with the values used at
        // the time the schema was last bumped. Updating this constant
        // is a deliberate act that must accompany any schema-version
        // bump.
        let platform = PlatformTuple::new("linux", "x64", Some("glibc".into()));
        let actual = compute_install_hash_v8(
            "pkg",
            "lock",
            &[],
            lpm_linker::LinkerMode::Isolated,
            ObjectIntegrityPolicy::Source,
            &platform,
        );
        let expected_v8 = "b99f6a3fef74c29d25caab369921536fbc05c4a1691c4cdf5ba51c91106ea1cf";
        assert_eq!(
            actual, expected_v8,
            "install-hash schema tag drift — bump INSTALL_HASH_SCHEMA_TAG and update this test \
             together. Current tag must produce the pinned hash for the fixed inputs."
        );
    }

    #[test]
    fn schema_tag_change_would_change_hash() {
        // Dual to the pin test above — prove the schema tag is
        // load-bearing. A v1 install-hash (no tag) of the same inputs
        // must NOT match the current v3 hash.
        fn v1_hash(pkg: &str, lock: &str) -> String {
            let mut h = Sha256::new();
            h.update(pkg.as_bytes());
            h.update(b"\x00");
            h.update(lock.as_bytes());
            hex::encode(h.finalize())
        }
        assert_ne!(
            compute_install_hash("pkg", "lock"),
            v1_hash("pkg", "lock"),
            "v2 must not collide with v1 — that's the whole point of the schema tag"
        );
    }

    #[test]
    fn workspace_root_detected() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        assert!(is_likely_workspace_root(dir.path()));
    }

    #[test]
    fn non_workspace_not_detected() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"a":"^1.0.0"}}"#,
        )
        .unwrap();
        assert!(!is_likely_workspace_root(dir.path()));
    }

    #[test]
    fn missing_package_json_not_workspace() {
        let dir = TempDir::new().unwrap();
        assert!(!is_likely_workspace_root(dir.path()));
    }

    #[test]
    fn missing_install_hash_returns_false() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        fs::write(p.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
        fs::write(p.join("lpm.lock"), "").unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        // No .lpm/install-hash
        let state = check_install_state(p);
        assert!(!state.up_to_date);
        assert!(state.hash.is_some());
    }

    // ── v2 mtime-fast-path tests ─────────────────────────

    fn setup_up_to_date_project_v2() -> TempDir {
        // Like `setup_up_to_date_project` but writes the install-hash
        // in v2 format (hash + mtime line) via `write_install_hash`.
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        fs::write(p.join("package.json"), r#"{"dependencies":{"a":"^1.0.0"}}"#).unwrap();
        let lock = write_test_lockfile(p);
        fs::create_dir_all(p.join("node_modules")).unwrap();
        let hash =
            compute_install_hash(&fs::read_to_string(p.join("package.json")).unwrap(), &lock);
        write_install_hash(p, &hash, lpm_linker::LinkerMode::default()).unwrap();
        dir
    }

    #[test]
    fn v2_fast_path_returns_up_to_date_on_matching_mtimes() {
        let dir = setup_up_to_date_project_v2();
        let _home = scoped_home_for(dir.path());
        let state = check_install_state(dir.path());
        assert!(state.up_to_date);
        assert!(state.hash.is_some());
    }

    #[test]
    fn a_project_whose_package_copies_changed_is_not_up_to_date() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let manifest = r#"{"dependencies":{"@prisma/client":"^6.0.0"},"devDependencies":{"patch-package":"8"}}"#;
        fs::write(p.join("package.json"), manifest).unwrap();
        let lock = write_test_lockfile(p);
        fs::create_dir_all(p.join("node_modules")).unwrap();
        let record = || {
            let hash = compute_install_hash(manifest, &lock);
            write_install_hash(p, &hash, lpm_linker::LinkerMode::default()).unwrap();
        };
        record();
        assert!(check_install_state(p).up_to_date);

        fs::create_dir(p.join("patches")).unwrap();
        fs::write(p.join("patches/a+1.0.0.patch"), "one").unwrap();
        assert!(!check_install_state(p).up_to_date, "a patch was added");
        record();
        assert!(check_install_state(p).up_to_date);
        fs::write(p.join("patches/a+1.0.0.patch"), "two").unwrap();
        assert!(!check_install_state(p).up_to_date, "a patch changed");

        record();
        let hash_file = p.join(".lpm/install-hash");
        let earlier: String = fs::read_to_string(&hash_file)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with("u:"))
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(&hash_file, earlier).unwrap();
        assert!(
            !check_install_state(p).up_to_date,
            "a release that shared the packages linked the project"
        );
    }

    #[test]
    fn installed_project_is_up_to_date_without_a_binary_lockfile() {
        let dir = setup_up_to_date_project_v2();
        let _home = scoped_home_for(dir.path());

        assert!(check_install_state(dir.path()).up_to_date);
    }

    #[test]
    fn leftover_binary_lockfile_keeps_install_from_fast_lane_success() {
        let dir = setup_up_to_date_project_v2();
        let _home = scoped_home_for(dir.path());
        fs::write(
            dir.path().join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME),
            b"LPMB leftover",
        )
        .unwrap();

        assert!(
            !check_install_state(dir.path()).up_to_date,
            "install must run so it can remove the leftover lpm.lockb"
        );
    }

    #[test]
    fn v2_fast_path_rejects_when_pkg_mtime_changes() {
        let dir = setup_up_to_date_project_v2();
        let _home = scoped_home_for(dir.path());
        // Sleep briefly to cross the mtime resolution boundary, then
        // rewrite package.json identically — content-equal but new mtime.
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"a":"^1.0.0"}}"#,
        )
        .unwrap();
        let state = check_install_state(dir.path());
        // Fast path rejects → falls through to hash path, which passes
        // (content is identical). End-to-end still says up-to-date, but
        // via the slow path this time.
        assert!(state.up_to_date);
    }

    #[test]
    fn v2_fast_path_rejects_when_content_actually_changed() {
        let dir = setup_up_to_date_project_v2();
        let _home = scoped_home_for(dir.path());
        // Rewrite package.json with different content (mtime also changes).
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"b":"^2.0.0"}}"#,
        )
        .unwrap();
        let state = check_install_state(dir.path());
        assert!(!state.up_to_date);
    }

    #[test]
    fn v2_fast_path_rejects_on_external_node_modules_mutation() {
        let dir = setup_up_to_date_project_v2();
        let _home = scoped_home_for(dir.path());
        // Touch node_modules so its mtime is AFTER install-hash's mtime.
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(dir.path().join("node_modules/.marker"), "").unwrap();
        let state = check_install_state(dir.path());
        assert!(
            !state.up_to_date,
            "external mutation under node_modules must invalidate fast path"
        );
    }

    #[test]
    fn project_local_install_stays_fresh_after_vite_cache_write_and_invalidates_on_deleted_entry() {
        let dir = setup_up_to_date_project_v2();
        let _home = scoped_home_for(dir.path());
        let nm = dir.path().join("node_modules");
        let store_pkg = nm.join(".lpm/a@1.0.0/node_modules/a");
        fs::create_dir_all(&store_pkg).unwrap();
        lpm_common::create_dir_symlink_or_junction(&store_pkg, &nm.join("a")).unwrap();
        let mut root_entries = std::collections::BTreeSet::new();
        root_entries.insert("a".to_string());
        let mut store_keys = std::collections::BTreeSet::new();
        store_keys.insert("a@1.0.0".to_string());
        let manifest = lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "project-local-v2".to_string(),
            linker_mode: "isolated".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries,
            store_keys,
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        };
        manifest.write_atomic(dir.path()).unwrap();

        // Simulate Vite writing node_modules/.vite after install-hash was written.
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::create_dir_all(nm.join(".vite")).unwrap();
        assert!(
            check_install_state(dir.path()).up_to_date,
            "Vite cache directory inside node_modules must not invalidate a healthy project-local install"
        );

        // Removing an owned dependency must still mark the install stale.
        lpm_common::remove_symlink_or_junction_entry(&nm.join("a")).unwrap();
        assert!(
            !check_install_state(dir.path()).up_to_date,
            "removing an owned dependency from node_modules must invalidate install state"
        );
    }

    #[test]
    fn a_bare_hash_file_has_its_project_linked_again() {
        // A v1 install-hash file (bare 64-char hex) names neither the shim
        // format nor the store key schema its install linked with, so its
        // matching hash isn't enough.
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        fs::write(p.join("package.json"), r#"{"dependencies":{"a":"^1.0.0"}}"#).unwrap();
        let lock = write_test_lockfile(p);
        fs::create_dir_all(p.join("node_modules")).unwrap();
        fs::create_dir_all(p.join(".lpm")).unwrap();
        let hash =
            compute_install_hash(&fs::read_to_string(p.join("package.json")).unwrap(), &lock);
        fs::write(p.join(".lpm").join("install-hash"), &hash).unwrap();
        assert!(!check_install_state(p).up_to_date);

        fs::write(
            p.join(".lpm").join("install-hash"),
            current_hash_file(&hash),
        )
        .unwrap();
        assert!(check_install_state(p).up_to_date);
    }

    #[test]
    fn write_install_hash_records_all_fast_path_metadata() {
        // Contract: file content is hash + mtime line + linker line + integrity line +
        // platform line + source-analysis line + dependency-engine line +
        // runtime fingerprint line + binary-sidecar expectation line.
        // Pins the on-disk format so a v1 reader still gets the hash on
        // line 1 (legacy compat), AND the mtime fast-path can detect
        // post-install config and platform flips without recomputing the full hash.
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        fs::write(p.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
        lpm_lockfile::Lockfile::default()
            .write_to_file(&p.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
        write_install_hash(p, "abc123", lpm_linker::LinkerMode::Hoisted).unwrap();
        let content = fs::read_to_string(p.join(".lpm").join("install-hash")).unwrap();
        let mut lines = content.lines();
        assert_eq!(lines.next().unwrap(), "abc123");
        let mtime_line = lines.next().unwrap();
        assert!(
            mtime_line.starts_with("m:"),
            "expected mtime line, got {mtime_line:?}"
        );
        let rest = mtime_line.strip_prefix("m:").unwrap();
        let parts: Vec<&str> = rest.split(':').collect();
        assert_eq!(parts.len(), 2, "mtime line must have two fields");
        assert!(parts[0].parse::<u64>().is_ok(), "pkg mtime must be u64");
        assert!(parts[1].parse::<u64>().is_ok(), "lock mtime must be u64");
        let linker_line = lines.next().unwrap();
        assert_eq!(
            linker_line, "l:hoisted",
            "expected linker line `l:hoisted`, got {linker_line:?}"
        );
        let integrity_line = lines.next().unwrap();
        assert_eq!(
            integrity_line, "i:source",
            "expected integrity line `i:source`, got {integrity_line:?}"
        );
        let platform_line = lines.next().unwrap();
        assert!(
            platform_line.starts_with("p:"),
            "expected platform line, got {platform_line:?}"
        );
        assert_eq!(lines.next(), Some("a:disabled"));
        assert_eq!(lines.next(), Some("e:none"));
        assert_eq!(lines.next(), Some("n:none"));
        assert_eq!(
            lines.next(),
            Some(format!("s:{}", lpm_linker::BIN_SHIM_FORMAT).as_str())
        );
        assert_eq!(
            lines.next(),
            Some(format!("k:{}", lpm_store::v2::GraphKey::SCHEMA_VERSION).as_str())
        );
        assert_eq!(
            lines.next(),
            Some(format!("r:{}", lpm_security::INSTALL_SCRIPT_RULES).as_str())
        );
        assert_eq!(
            lines.next(),
            Some(format!("w:{WORKSPACE_LINK_LAYOUT}").as_str())
        );
        assert_eq!(
            lines.next(),
            Some(format!("y:{INSTALL_LAYOUT_EPOCH}").as_str())
        );
        assert_eq!(lines.next(), Some("h:flat"));
        assert_eq!(lines.next(), Some("im:auto"));
        assert_eq!(lines.next(), Some("vs:flat:none"));
        assert_eq!(lines.next(), Some("u:project:none"));
        assert_eq!(
            lines.next(),
            Some(format!("v:{}", lpm_store::StoreVersion::from_env()).as_str()),
            "the store generation a replay repeats"
        );
        assert_eq!(lines.next(), None, "outside an install, no command options");
    }

    /// A project linked before `.cmd` shims named their targets from
    /// `%dp0%` holds shims that break for a non-ASCII user folder, or none
    /// under a path with `'` or `&`; it isn't up to date until linked again.
    #[cfg(windows)]
    #[test]
    fn a_project_linked_with_older_windows_shims_is_not_up_to_date() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg = r#"{"dependencies":{}}"#;
        fs::write(p.join("package.json"), pkg).unwrap();
        lpm_lockfile::Lockfile::default()
            .write_to_file(&p.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        let hash = check_install_state_with_content(p, pkg).hash.unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::default()).unwrap();
        assert!(check_install_state_with_content(p, pkg).up_to_date);

        let hash_file = p.join(".lpm").join("install-hash");
        let older: String = fs::read_to_string(&hash_file)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with("s:"))
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(&hash_file, older).unwrap();

        assert!(!check_install_state_with_content(p, pkg).up_to_date);
    }

    /// A project linked before a store key covered its packages' bytes may
    /// hold what another project installed; it isn't up to date until
    /// linked again, by either freshness check.
    #[test]
    fn a_project_linked_under_an_earlier_store_key_schema_is_not_up_to_date() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg = r#"{"dependencies":{}}"#;
        fs::write(p.join("package.json"), pkg).unwrap();
        lpm_lockfile::Lockfile::default()
            .write_to_file(&p.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        let hash = check_install_state_with_content(p, pkg).hash.unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::default()).unwrap();
        assert!(check_install_state_with_content(p, pkg).up_to_date);
        assert!(check_install_state(p).up_to_date);

        let hash_file = p.join(".lpm").join("install-hash");
        let written = fs::read_to_string(&hash_file).unwrap();
        for earlier in ["", "k:5\n"] {
            let older: String = written
                .lines()
                .filter(|line| !line.starts_with("k:"))
                .map(|line| format!("{line}\n"))
                .chain([earlier.to_owned()])
                .collect();
            fs::write(&hash_file, older).unwrap();

            assert!(!check_install_state_with_content(p, pkg).up_to_date);
            assert!(!check_install_state(p).up_to_date);
        }
    }

    #[test]
    fn a_project_installed_under_earlier_install_script_rules_is_not_up_to_date() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg = r#"{"dependencies":{}}"#;
        fs::write(p.join("package.json"), pkg).unwrap();
        fs::write(p.join("lpm.lock"), "").unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        let hash = check_install_state_with_content(p, pkg).hash.unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::default()).unwrap();
        assert!(check_install_state_with_content(p, pkg).up_to_date);

        let hash_file = p.join(".lpm").join("install-hash");
        let written = fs::read_to_string(&hash_file).unwrap();
        for earlier in ["", "r:1\n"] {
            let older: String = written
                .lines()
                .filter(|line| !line.starts_with("r:"))
                .map(|line| format!("{line}\n"))
                .chain([earlier.to_owned()])
                .collect();
            fs::write(&hash_file, older).unwrap();

            assert!(!check_install_state_with_content(p, pkg).up_to_date);
            assert!(!check_install_state(p).up_to_date);
        }
    }

    #[test]
    fn a_workspace_project_linked_under_an_earlier_workspace_link_layout_is_not_up_to_date() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg = r#"{"workspaces":["packages/*"],"dependencies":{}}"#;
        fs::write(p.join("package.json"), pkg).unwrap();
        fs::write(p.join("lpm.lock"), "").unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        let hash = check_install_state_with_content(p, pkg).hash.unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::default()).unwrap();
        assert!(check_install_state_with_content(p, pkg).up_to_date);
        assert!(check_install_state(p).up_to_date);

        let hash_file = p.join(".lpm").join("install-hash");
        let written = fs::read_to_string(&hash_file).unwrap();
        for earlier in ["", "w:1\n"] {
            let older: String = written
                .lines()
                .filter(|line| !line.starts_with("w:"))
                .map(|line| format!("{line}\n"))
                .chain([earlier.to_owned()])
                .collect();
            fs::write(&hash_file, older).unwrap();

            assert!(!check_install_state_with_content(p, pkg).up_to_date);
            assert!(!check_install_state(p).up_to_date);
        }
    }

    #[test]
    fn a_project_outside_any_workspace_stays_up_to_date_across_the_workspace_link_layout() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg = r#"{"dependencies":{}}"#;
        fs::write(p.join("package.json"), pkg).unwrap();
        fs::write(p.join("lpm.lock"), "").unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        let hash = check_install_state_with_content(p, pkg).hash.unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::default()).unwrap();

        let hash_file = p.join(".lpm").join("install-hash");
        let written = fs::read_to_string(&hash_file).unwrap();
        let earlier: String = written
            .lines()
            .filter(|line| !line.starts_with("w:"))
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(&hash_file, earlier).unwrap();

        assert!(check_install_state_with_content(p, pkg).up_to_date);
        assert!(check_install_state(p).up_to_date);
    }

    #[test]
    fn a_member_whose_sibling_manifest_is_broken_is_still_relinked_under_an_earlier_layout() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let _home = scoped_home_for(root);
        fs::write(
            root.join("package.json"),
            r#"{"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::create_dir_all(root.join("packages/broken")).unwrap();
        fs::write(root.join("packages/broken/package.json"), "{ not json").unwrap();
        let p = root.join("packages/app");
        fs::create_dir_all(p.join("node_modules")).unwrap();
        let pkg = r#"{"name":"app","dependencies":{}}"#;
        fs::write(p.join("package.json"), pkg).unwrap();
        fs::write(p.join("lpm.lock"), "").unwrap();
        let hash = check_install_state_with_content(&p, pkg).hash.unwrap();
        write_install_hash(&p, &hash, lpm_linker::LinkerMode::default()).unwrap();

        let hash_file = p.join(".lpm").join("install-hash");
        let earlier: String = fs::read_to_string(&hash_file)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with("w:"))
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(&hash_file, earlier).unwrap();

        assert!(!check_install_state_with_content(&p, pkg).up_to_date);
        assert!(!check_install_state(&p).up_to_date);
    }

    #[test]
    fn install_hash_reserves_node_runtime_fingerprint_metadata() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        fs::write(p.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
        fs::write(p.join("lpm.lock"), "").unwrap();

        write_install_hash(p, "abc123", lpm_linker::LinkerMode::Hoisted).unwrap();

        let content = fs::read_to_string(p.join(".lpm").join("install-hash")).unwrap();
        assert!(
            content.lines().any(|line| line == "n:none"),
            "install-hash must reserve a stable node runtime fingerprint line: {content:?}"
        );
    }

    #[test]
    fn runtime_fingerprint_refresh_preserves_other_install_state_metadata() {
        const OLD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const NEW: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        fs::write(p.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
        fs::write(p.join("lpm.lock"), "").unwrap();
        let platform = PlatformTuple::current();
        write_install_hash_with_integrity_platform_and_dependency_engine(
            p,
            "abc123",
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &platform,
            "1:22.0.0",
            Some(OLD),
        )
        .unwrap();
        let path = p.join(".lpm").join("install-hash");
        let before = fs::read_to_string(&path).unwrap();
        let expected = before.replace(&format!("n:{OLD}"), &format!("n:{NEW}"));

        let refreshed =
            refresh_install_hash_node_runtime_fingerprint(p, "1:22.0.0", Some(NEW)).unwrap();

        assert!(refreshed);
        assert_eq!(fs::read_to_string(path).unwrap(), expected);
    }

    #[test]
    fn runtime_fingerprint_refresh_appends_missing_metadata() {
        const FINGERPRINT: &str =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let legacy = "hash\nm:1:2\nl:hoisted\ni:source\np:linux/x64/glibc\ne:1:22.0.0\n";

        let updated =
            replace_node_runtime_fingerprint(legacy, "1:22.0.0", Some(FINGERPRINT)).unwrap();

        assert_eq!(updated, format!("{legacy}n:{FINGERPRINT}\n"));
    }

    #[test]
    fn runtime_fingerprint_refresh_rejects_changed_engine_key() {
        const FINGERPRINT: &str =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let state = "hash\nm:1:2\nl:hoisted\ni:source\np:linux/x64/glibc\ne:1:23.0.0\nn:none\n";

        assert!(replace_node_runtime_fingerprint(state, "1:22.0.0", Some(FINGERPRINT)).is_none());
    }

    #[test]
    fn unconstrained_dependency_engine_context_preserves_v8_hash() {
        let platform = PlatformTuple::new("linux", "x64", Some("glibc".into()));
        let v8 = compute_install_hash_v8(
            "pkg",
            "lock",
            &[],
            lpm_linker::LinkerMode::Isolated,
            ObjectIntegrityPolicy::Source,
            &platform,
        );
        let v9 = compute_install_hash_v9(
            "pkg",
            "lock",
            &[],
            lpm_linker::LinkerMode::Isolated,
            ObjectIntegrityPolicy::Source,
            &platform,
            "none",
        );

        assert_eq!(v9, v8);
    }

    #[test]
    fn constrained_dependency_engine_context_changes_with_runtime_or_strictness() {
        let platform = PlatformTuple::new("linux", "x64", Some("glibc".into()));
        let hash_for = |dependency_engine_key| {
            compute_install_hash_v9(
                "pkg",
                "lock",
                &[],
                lpm_linker::LinkerMode::Isolated,
                ObjectIntegrityPolicy::Source,
                &platform,
                dependency_engine_key,
            )
        };

        let strict_node_22 = hash_for("1:22.0.0");
        assert_ne!(strict_node_22, hash_for("1:20.0.0"));
        assert_ne!(strict_node_22, hash_for("0:22.0.0"));
    }

    #[test]
    fn write_install_hash_records_current_platform_tuple() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        fs::write(p.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
        fs::write(p.join("lpm.lock"), "").unwrap();

        write_install_hash(p, "abc123", lpm_linker::LinkerMode::Hoisted).unwrap();

        let content = fs::read_to_string(p.join(".lpm").join("install-hash")).unwrap();
        let expected = format!("p:{}", platform_tuple_key(&PlatformTuple::current()));
        let platform_line = content
            .lines()
            .nth(4)
            .expect("install-hash must include a platform tuple line");
        assert_eq!(
            platform_line, expected,
            "install-hash must record the current host platform tuple"
        );
    }

    /// `install-hash` is the freshness short-circuit `lpm dev` and the
    /// install fast lane consult. On shared hosts a default-umask
    /// (0o644) write lets any local uid forge or truncate it.
    /// The Unix create path must land at 0o600.
    #[cfg(unix)]
    #[test]
    fn install_hash_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        fs::write(p.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
        fs::write(p.join("lpm.lock"), "").unwrap();
        write_install_hash(p, "abc123", lpm_linker::LinkerMode::Hoisted).unwrap();
        let mode = fs::metadata(p.join(".lpm").join("install-hash"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            ".lpm/install-hash must be 0o600 on Unix, got {:#o}",
            mode
        );
    }

    /// Bug-fix idempotency: a second `write_install_hash` call must
    /// also leave the file at 0o600 — even if a prior actor
    /// (re-installed by another tool, manually edited) chmodded
    /// the file to 0o644. Atomic rename of a freshly-opened 0o600
    /// tmp file guarantees the destination perms regardless of the
    /// prior state.
    #[cfg(unix)]
    #[test]
    fn install_hash_rewrite_resets_perms_to_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        fs::write(p.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
        fs::write(p.join("lpm.lock"), "").unwrap();
        write_install_hash(p, "first", lpm_linker::LinkerMode::Hoisted).unwrap();
        let path = p.join(".lpm").join("install-hash");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write_install_hash(p, "second", lpm_linker::LinkerMode::Hoisted).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "rewrite must restore 0o600, got {:#o}", mode);
    }

    #[test]
    fn state_publication_replaces_complete_content_without_leaving_temporary_files() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("install-hash");
        write_state_file_owner_only(&path, b"previous complete state").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"previous complete state");
        let replacement = vec![b'x'; 8192];
        write_state_file_owner_only(&path, &replacement).unwrap();
        assert_eq!(fs::read(&path).unwrap(), replacement);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn state_publication_replaces_the_file_without_mutating_open_readers() {
        use std::io::Read;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("install-hash");
        write_state_file_owner_only(&path, b"previous complete state").unwrap();
        let mut previous = fs::File::open(&path).unwrap();
        let replacement = vec![b'x'; 8192];
        write_state_file_owner_only(&path, &replacement).unwrap();
        let mut retained = Vec::new();
        previous.read_to_end(&mut retained).unwrap();
        assert_eq!(retained, b"previous complete state");
        assert_eq!(fs::read(&path).unwrap(), replacement);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn absent_or_invalid_state_cache_requires_install_validation() {
        let dir = setup_up_to_date_project_v2();
        let project = dir.path();
        let _home = scoped_home_for(project);
        assert!(check_install_state(project).up_to_date);
        let path = project.join(".lpm/install-hash");
        let saved = fs::read(&path).unwrap();
        for content in [b"".as_slice(), b"\xff", &saved[..8]] {
            write_state_file_owner_only(&path, content).unwrap();
            assert!(!check_install_state(project).up_to_date);
        }
        fs::remove_file(path).unwrap();
        assert!(!check_install_state(project).up_to_date);
    }

    #[test]
    fn local_source_sentinel_is_published_empty_and_removed_when_unneeded() {
        let dir = TempDir::new().unwrap();
        let project = dir.path();
        fs::write(
            project.join("package.json"),
            r#"{"dependencies":{"local":"file:../local"}}"#,
        )
        .unwrap();
        fs::write(project.join("lpm.lock"), "").unwrap();
        write_install_hash(project, "hash", lpm_linker::LinkerMode::Isolated).unwrap();
        let sentinel = project.join(".lpm/has-local-sources");
        assert_eq!(fs::read(&sentinel).unwrap(), b"");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&sentinel).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::write(project.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
        write_install_hash(project, "hash", lpm_linker::LinkerMode::Isolated).unwrap();
        assert!(!sentinel.exists());
    }

    #[test]
    fn unchanged_runtime_fingerprint_does_not_republish_the_state_file() {
        let dir = TempDir::new().unwrap();
        let project = dir.path();
        fs::create_dir(project.join(".lpm")).unwrap();
        let path = project.join(".lpm/install-hash");
        let fingerprint = "a".repeat(64);
        let original = format!("hash\ne:1:22.0.0\nn:{fingerprint}\n");
        write_state_file_owner_only(&path, original.as_bytes()).unwrap();
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1234);
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(
            !refresh_install_hash_node_runtime_fingerprint(project, "1:22.0.0", Some(&fingerprint))
                .unwrap()
        );
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), old);
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(!refresh_install_hash_node_runtime_fingerprint(project, "1:23.0.0", None).unwrap());
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), old);
    }

    #[test]
    fn linker_mode_folds_into_install_hash() {
        // v6 contract: switching linker mode must produce a different
        // hash for the same manifest + lockfile. Pre-v6 the hash only
        // keyed off content, so a post-install env/config flip left
        // the hash matching and the up-to-date fast-exit fired.
        let isolated =
            compute_install_hash_v6("pkg", "lock", &[], lpm_linker::LinkerMode::Isolated);
        let hoisted = compute_install_hash_v6("pkg", "lock", &[], lpm_linker::LinkerMode::Hoisted);
        assert_ne!(
            isolated, hoisted,
            "v6 must distinguish linker modes — otherwise the freshness \
             cache stays warm across `LPM_LINKER` flips and silently \
             leaves the project on the prior layout."
        );
    }

    #[test]
    fn integrity_policy_folds_into_install_hash() {
        let platform = PlatformTuple::new("linux", "x64", Some("glibc".into()));
        let source = compute_install_hash_v8(
            "pkg",
            "lock",
            &[],
            lpm_linker::LinkerMode::Isolated,
            ObjectIntegrityPolicy::Source,
            &platform,
        );
        let tree = compute_install_hash_v8(
            "pkg",
            "lock",
            &[],
            lpm_linker::LinkerMode::Isolated,
            ObjectIntegrityPolicy::Tree,
            &platform,
        );
        assert_ne!(
            source, tree,
            "v8 must distinguish object integrity policies so a source/tree config flip \
             cannot reuse the prior install freshness state"
        );
    }

    #[test]
    fn source_analysis_policy_folds_into_install_hash() {
        let platform = PlatformTuple::current();
        let enabled = compute_install_hash_v10(
            "pkg",
            "lock",
            &[],
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &platform,
            InstallHashContext {
                security_analysis_policy: SecurityAnalysisPolicy::Enabled,
                ..InstallHashContext::default()
            },
        );
        let disabled = compute_install_hash_v10(
            "pkg",
            "lock",
            &[],
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &platform,
            InstallHashContext {
                dependency_engine_key: "none",
                security_analysis_policy: SecurityAnalysisPolicy::Disabled,
            },
        );

        assert_ne!(enabled, disabled);
    }

    #[test]
    fn platform_tuple_folds_into_install_hash() {
        let glibc = PlatformTuple::new("linux", "x64", Some("glibc".into()));
        let musl = PlatformTuple::new("linux", "x64", Some("musl".into()));
        let glibc_hash = compute_install_hash_v8(
            "pkg",
            "lock",
            &[],
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &glibc,
        );
        let musl_hash = compute_install_hash_v8(
            "pkg",
            "lock",
            &[],
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &musl,
        );
        assert_ne!(
            glibc_hash, musl_hash,
            "v8 must distinguish host libc so a glibc/musl cache move reruns install filtering"
        );
    }

    #[test]
    fn mtime_fast_path_bails_when_stored_linker_differs() {
        // Pin: an install-hash file whose stored linker line says
        // `l:isolated` must NOT short-circuit a freshness check that
        // resolves to `hoisted`. Without this guard, a user setting
        // `LPM_LINKER=hoisted` after a successful isolated install
        // would see "up to date" until they touched a manifest.
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        fs::write(p.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
        fs::write(p.join("lpm.lock"), "lock").unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        // Write the install-hash for an isolated layout.
        write_install_hash(p, "deadbeef", lpm_linker::LinkerMode::Isolated).unwrap();
        // Mtime fast path with matching linker → up_to_date.
        let pkg_content = fs::read_to_string(p.join("package.json")).unwrap();
        let platform = PlatformTuple::current();
        let same = try_mtime_fast_path(
            FreshnessPaths {
                recorded_state: None,
                project_dir: p,
                lockfile: None,
                lock_path_override: None,
                enforce_node_modules_mtime: true,
                allow_restamp_install_hash: true,
                manifest_already_parsed: false,
                resolved_import_method: None,
            },
            &pkg_content,
            lpm_linker::LinkerMode::Isolated,
            ObjectIntegrityPolicy::Source,
            &platform,
            lpm_store::StoreVersion::V2,
            InstallHashContext::default(),
        );
        assert!(
            same.is_some_and(|s| s.up_to_date),
            "matching linker should keep up_to_date=true on the fast path"
        );
        // Mtime fast path with FLIPPED linker → bails (returns None).
        let flipped = try_mtime_fast_path(
            FreshnessPaths {
                recorded_state: None,
                project_dir: p,
                lockfile: None,
                lock_path_override: None,
                enforce_node_modules_mtime: true,
                allow_restamp_install_hash: true,
                manifest_already_parsed: false,
                resolved_import_method: None,
            },
            &pkg_content,
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &platform,
            lpm_store::StoreVersion::V2,
            InstallHashContext::default(),
        );
        assert!(
            flipped.is_none(),
            "stored linker `isolated` must NOT short-circuit a check \
             resolving to `hoisted`; the freshness gate is load-bearing \
             for env/config-driven layout flips"
        );
    }

    #[test]
    fn mtime_fast_path_bails_when_stored_platform_differs() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        fs::write(p.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
        fs::write(p.join("lpm.lock"), "lock").unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        fs::create_dir_all(p.join(".lpm")).unwrap();

        let content = format!(
            "deadbeef\nm:{}:{}\nl:hoisted\ni:source\np:alien/ghost/unknown\n",
            mtime_ns(&p.join("package.json")).unwrap(),
            mtime_ns(&p.join("lpm.lock")).unwrap()
        );
        fs::write(p.join(".lpm").join("install-hash"), content).unwrap();

        let pkg_content = fs::read_to_string(p.join("package.json")).unwrap();
        let fast = try_mtime_fast_path(
            FreshnessPaths {
                recorded_state: None,
                project_dir: p,
                lockfile: None,
                lock_path_override: None,
                enforce_node_modules_mtime: true,
                allow_restamp_install_hash: true,
                manifest_already_parsed: false,
                resolved_import_method: None,
            },
            &pkg_content,
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &PlatformTuple::current(),
            lpm_store::StoreVersion::V2,
            InstallHashContext::default(),
        );
        assert!(
            fast.is_none(),
            "stored platform tuple must not short-circuit a check running on a different host"
        );
    }

    #[test]
    fn mtime_fast_path_bails_when_dependency_engine_context_differs() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        fs::write(p.join("package.json"), r#"{"dependencies":{}}"#).unwrap();
        fs::write(p.join("lpm.lock"), "lock").unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        let platform = PlatformTuple::current();
        write_install_hash_with_integrity_platform_and_dependency_engine(
            p,
            "deadbeef",
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &platform,
            "1:22.0.0",
            None,
        )
        .unwrap();

        let pkg_content = fs::read_to_string(p.join("package.json")).unwrap();
        let fast = try_mtime_fast_path(
            FreshnessPaths {
                recorded_state: None,
                project_dir: p,
                lockfile: None,
                lock_path_override: None,
                enforce_node_modules_mtime: true,
                allow_restamp_install_hash: true,
                manifest_already_parsed: false,
                resolved_import_method: None,
            },
            &pkg_content,
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &platform,
            lpm_store::StoreVersion::V2,
            InstallHashContext {
                dependency_engine_key: "1:20.0.0",
                security_analysis_policy:
                    crate::source_analysis_config::DEFAULT_SECURITY_ANALYSIS_POLICY,
            },
        );

        assert!(fast.is_none());
    }

    #[test]
    fn integrity_policy_flip_invalidates_matching_install_state() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let package_json = r#"{"dependencies":{"a":"^1.0.0"}}"#;
        let lock = "lock-content";
        fs::write(p.join("package.json"), package_json).unwrap();
        fs::write(p.join("lpm.lock"), lock).unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();

        let platform = PlatformTuple::current();
        let source_hash = compute_install_hash_v8(
            package_json,
            lock,
            &[],
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &platform,
        );
        write_install_hash_with_integrity_and_platform(
            p,
            &source_hash,
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &platform,
        )
        .unwrap();

        let source_state = check_install_state_with_linker_and_integrity(
            p,
            package_json,
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
        );
        assert!(
            source_state.up_to_date,
            "matching source policy should keep the install state warm"
        );

        let tree_state = check_install_state_with_linker_and_integrity(
            p,
            package_json,
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Tree,
        );
        assert!(
            !tree_state.up_to_date,
            "switching to tree integrity must force the install pipeline to run"
        );
    }

    #[test]
    fn check_install_state_with_content_returns_not_up_to_date_on_invalid_lpm_linker() {
        // Pin: even when the cache is warm and would otherwise match,
        // a syntactically invalid `LPM_LINKER` MUST surface as
        // `up_to_date = false` so the trailing install pipeline can
        // emit the parse error. Pre-fix the helper fell back to
        // `LinkerMode::Isolated` and silently produced `up_to_date =
        // true` — letting the bare `lpm install` sync fast lane and
        // `lpm dev`'s `needs_install` helper short-circuit on
        // misconfigured environments.
        let _env = crate::test_env::ScopedEnv::set([("LPM_LINKER", "symlink".into())]);

        let dir = setup_up_to_date_project_v2();
        let pkg_content = fs::read_to_string(dir.path().join("package.json")).unwrap();
        let state = check_install_state_with_content(dir.path(), &pkg_content);

        assert!(
            !state.up_to_date,
            "warm cache must NOT short-circuit when LPM_LINKER is invalid \
             — the trailing install pipeline is the fail-loud seam"
        );
        // `dev.rs::needs_install` reads `state.hash`; `None` means "no
        // package.json" and skips install. The placeholder hash forces
        // an install attempt instead, which surfaces the parse error.
        assert!(
            state.hash.is_some(),
            "hash must be Some(_) so dev / sync-fast-lane callers \
             trigger install — None signals 'no package.json' and \
             would silently mask the misconfigured env"
        );
    }

    #[test]
    fn check_install_state_returns_not_up_to_date_on_invalid_lpm_linker() {
        // Sibling pin for the entry point that does its own pkg.json
        // read. Same contract as the `_with_content` variant above.
        let _env = crate::test_env::ScopedEnv::set([("LPM_LINKER", "symlink".into())]);

        let dir = setup_up_to_date_project_v2();
        let state = check_install_state(dir.path());

        assert!(
            !state.up_to_date,
            "warm cache must NOT short-circuit through `check_install_state` \
             when LPM_LINKER is invalid"
        );
        assert!(state.hash.is_some());
    }

    #[test]
    fn check_install_state_with_content_skips_pkg_read() {
        // Contract: the fast-lane variant must behave identically to
        // `check_install_state` when given the correct content.
        let dir = setup_up_to_date_project_v2();
        let _home = scoped_home_for(dir.path());
        let content = fs::read_to_string(dir.path().join("package.json")).unwrap();
        let state = check_install_state_with_content(dir.path(), &content);
        assert!(state.up_to_date);
    }

    #[test]
    fn is_workspace_root_content_detects_workspace_key() {
        assert!(is_workspace_root_content(
            r#"{"name":"root","workspaces":["packages/*"]}"#
        ));
        assert!(!is_workspace_root_content(r#"{"name":"leaf"}"#));
    }

    // ── day-3 (F7a): file/link manifest folding ────────────

    fn make_dir_dep(parent: &Path, name: &str, version: &str) -> std::path::PathBuf {
        let dir = parent.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("package.json"),
            format!(r#"{{"name":"{name}","version":"{version}"}}"#),
        )
        .unwrap();
        dir
    }

    #[test]
    fn collect_file_link_manifest_bytes_empty_for_no_local_deps() {
        // Project with only registry deps produces an empty manifest
        // bytes buffer — preserves the v2 hash semantic (post-tag-bump).
        let dir = TempDir::new().unwrap();
        let pkg = r#"{"dependencies":{"lodash":"^4.0.0"}}"#;
        let bytes =
            collect_file_link_manifest_bytes(dir.path(), pkg, lpm_store::StoreVersion::from_env());
        assert!(bytes.is_empty());
    }

    #[test]
    fn collect_file_link_manifest_bytes_picks_up_file_directory_dep() {
        // Single file: directory dep → its package.json content
        // appears in the buffer.
        let dir = TempDir::new().unwrap();
        let _ = make_dir_dep(dir.path(), "local-dep", "1.0.0");
        let pkg = r#"{"dependencies":{"local-dep":"file:./local-dep"}}"#;
        let bytes =
            collect_file_link_manifest_bytes(dir.path(), pkg, lpm_store::StoreVersion::from_env());
        assert!(!bytes.is_empty());
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("local-dep"));
        assert!(s.contains("1.0.0"));
    }

    #[test]
    fn collect_file_link_manifest_bytes_picks_up_link_directory_dep() {
        // Same shape for `link:` (day-4 will materialize it; day-3
        // F7a already invalidates correctly when it appears).
        let dir = TempDir::new().unwrap();
        let _ = make_dir_dep(dir.path(), "linked", "0.5.0");
        let pkg = r#"{"dependencies":{"linked":"link:./linked"}}"#;
        let bytes =
            collect_file_link_manifest_bytes(dir.path(), pkg, lpm_store::StoreVersion::from_env());
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("linked"));
        assert!(s.contains("0.5.0"));
    }

    #[test]
    fn collect_file_link_manifest_bytes_skips_file_tarball() {
        // A `file:./foo.tgz` (regular file, not a directory) is
        // content-integrity-locked elsewhere; F7a explicitly excludes
        // it from the up-to-date freshness signal.
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("foo.tgz"), b"fake tarball bytes").unwrap();
        let pkg = r#"{"dependencies":{"foo":"file:./foo.tgz"}}"#;
        let bytes =
            collect_file_link_manifest_bytes(dir.path(), pkg, lpm_store::StoreVersion::from_env());
        assert!(bytes.is_empty(), "file: tarball must not contribute to F7a");
    }

    #[test]
    fn collect_file_link_manifest_bytes_recurses_into_transitive_local_deps() {
        // A → B (file:); B → C (file:). Both B and C's package.json
        // appear in the buffer.
        let dir = TempDir::new().unwrap();
        let b = make_dir_dep(dir.path(), "B", "1.0.0");
        let _ = make_dir_dep(&b, "C", "2.0.0");
        // Rewrite B's package.json so it declares C as a file: dep.
        fs::write(
            b.join("package.json"),
            r#"{"name":"B","version":"1.0.0","dependencies":{"C":"file:./C"}}"#,
        )
        .unwrap();
        let pkg = r#"{"dependencies":{"B":"file:./B"}}"#;
        let bytes =
            collect_file_link_manifest_bytes(dir.path(), pkg, lpm_store::StoreVersion::from_env());
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("\"name\":\"B\""), "B's manifest must appear");
        assert!(s.contains("\"name\":\"C\""), "C's manifest must appear");
    }

    #[test]
    fn collect_file_link_manifest_bytes_realpath_cycle_detect() {
        // A → B (file:); B → A (file:). Realpath dedupe stops the
        // recursion; the function returns without infinite-looping.
        let dir = TempDir::new().unwrap();
        let a = make_dir_dep(dir.path(), "A", "1.0.0");
        let b = make_dir_dep(dir.path(), "B", "1.0.0");
        fs::write(
            a.join("package.json"),
            r#"{"name":"A","version":"1.0.0","dependencies":{"B":"file:../B"}}"#,
        )
        .unwrap();
        fs::write(
            b.join("package.json"),
            r#"{"name":"B","version":"1.0.0","dependencies":{"A":"file:../A"}}"#,
        )
        .unwrap();
        let pkg = r#"{"dependencies":{"A":"file:./A"}}"#;
        // If cycle-detect is broken, this hangs forever or stack-
        // overflows. Test passes if it returns within a reasonable
        // time budget (test harness's ~60s default).
        let bytes =
            collect_file_link_manifest_bytes(dir.path(), pkg, lpm_store::StoreVersion::from_env());
        let s = String::from_utf8_lossy(&bytes);
        // Both A and B appear exactly once.
        assert_eq!(s.matches("\"name\":\"A\"").count(), 1);
        assert_eq!(s.matches("\"name\":\"B\"").count(), 1);
    }

    #[test]
    fn collect_file_link_manifest_bytes_depth_bound_at_3() {
        // A → B → C → D. Depth bound is 3 levels deep relative to the
        // consumer, so the consumer's pkg.json (depth 0) processes A
        // (depth 0 walking adds A's manifest to buf and recurses
        // walk(depth=1)), A's deps (depth 1) processes B, B's deps
        // (depth 2) processes C, C's deps (depth 3) — at depth==3
        // walk returns immediately without processing D. Net: A, B, C
        // appear; D does not.
        let dir = TempDir::new().unwrap();
        let a = make_dir_dep(dir.path(), "A", "1.0.0");
        let b = make_dir_dep(&a, "B", "1.0.0");
        let c = make_dir_dep(&b, "C", "1.0.0");
        let _d = make_dir_dep(&c, "D", "1.0.0");
        fs::write(
            a.join("package.json"),
            r#"{"name":"A","version":"1.0.0","dependencies":{"B":"file:./B"}}"#,
        )
        .unwrap();
        fs::write(
            b.join("package.json"),
            r#"{"name":"B","version":"1.0.0","dependencies":{"C":"file:./C"}}"#,
        )
        .unwrap();
        fs::write(
            c.join("package.json"),
            r#"{"name":"C","version":"1.0.0","dependencies":{"D":"file:./D"}}"#,
        )
        .unwrap();
        let pkg = r#"{"dependencies":{"A":"file:./A"}}"#;
        let bytes =
            collect_file_link_manifest_bytes(dir.path(), pkg, lpm_store::StoreVersion::from_env());
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("\"name\":\"A\""));
        assert!(s.contains("\"name\":\"B\""));
        assert!(s.contains("\"name\":\"C\""));
        assert!(
            !s.contains("\"name\":\"D\""),
            "depth bound must exclude D (depth 4)",
        );
    }

    #[test]
    fn collect_file_link_manifest_bytes_deterministic_across_runs() {
        // Same project state → same bytes. This is what install-hash
        // determinism depends on. The HashSet iteration order in the
        // walk could break this if `buf` weren't sorted at the end.
        let dir = TempDir::new().unwrap();
        let _ = make_dir_dep(dir.path(), "alpha", "1.0.0");
        let _ = make_dir_dep(dir.path(), "beta", "1.0.0");
        let pkg = r#"{"dependencies":{"alpha":"file:./alpha","beta":"file:./beta"}}"#;

        let b1 =
            collect_file_link_manifest_bytes(dir.path(), pkg, lpm_store::StoreVersion::from_env());
        let b2 =
            collect_file_link_manifest_bytes(dir.path(), pkg, lpm_store::StoreVersion::from_env());
        assert_eq!(b1, b2, "F7a output must be deterministic");
        assert!(!b1.is_empty());
    }

    #[test]
    fn install_hash_invalidates_on_file_dep_pkg_json_edit() {
        // The point of F7a: editing a local source's package.json
        // changes the install-hash, so the up-to-date check returns
        // `false` and the install runs.
        let dir = TempDir::new().unwrap();
        let local = make_dir_dep(dir.path(), "local", "1.0.0");
        let pkg = r#"{"dependencies":{"local":"file:./local"}}"#;

        let bytes_before =
            collect_file_link_manifest_bytes(dir.path(), pkg, lpm_store::StoreVersion::from_env());
        let hash_before = compute_install_hash_v3(pkg, "lock", &bytes_before);

        // Edit the source's package.json (bump version, add a dep, etc.).
        fs::write(
            local.join("package.json"),
            r#"{"name":"local","version":"2.0.0"}"#,
        )
        .unwrap();

        let bytes_after =
            collect_file_link_manifest_bytes(dir.path(), pkg, lpm_store::StoreVersion::from_env());
        let hash_after = compute_install_hash_v3(pkg, "lock", &bytes_after);

        assert_ne!(
            hash_before, hash_after,
            "F7a contract: editing a file: dep's package.json must invalidate the install hash",
        );
    }

    #[test]
    fn check_install_state_invalidates_after_file_dep_pkg_json_edit() {
        // End-to-end through `check_install_state` (the install-time
        // entry point): a project that's "up-to-date", then a local-
        // dep edit, then re-check → no longer up-to-date.
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let local = make_dir_dep(p, "local", "1.0.0");
        let pkg = r#"{"dependencies":{"local":"file:./local"}}"#;
        fs::write(p.join("package.json"), pkg).unwrap();
        let lock = write_test_lockfile(p);
        fs::create_dir_all(p.join("node_modules")).unwrap();

        // Compute and write the v3 hash AS THE INSTALL PIPELINE
        // WOULD (with file/link bytes folded in).
        let bytes = collect_file_link_manifest_bytes(p, pkg, lpm_store::StoreVersion::from_env());
        let initial_hash = compute_install_hash_v3(pkg, &lock, &bytes);
        write_install_hash(p, &initial_hash, lpm_linker::LinkerMode::default()).unwrap();
        let _home = scoped_home_for(p);

        // Sanity: up-to-date right after install.
        assert!(check_install_state(p).up_to_date);

        // Sleep to cross mtime resolution boundary, then edit the
        // local source's manifest. Note the consumer's package.json
        // and lpm.lock are unchanged; only the file: dep changed.
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(
            local.join("package.json"),
            r#"{"name":"local","version":"2.0.0"}"#,
        )
        .unwrap();

        let state_after = check_install_state(p);
        assert!(
            !state_after.up_to_date,
            "F7a contract: edits to a file: dep's package.json must surface as needs-install",
        );
    }

    #[test]
    fn collect_file_link_manifest_bytes_includes_workspace_members() {
        let dir = TempDir::new().unwrap();
        let root_pkg = r#"{"name":"root","workspaces":["packages/*"]}"#;
        fs::write(dir.path().join("package.json"), root_pkg).unwrap();
        fs::create_dir_all(dir.path().join("packages/foo")).unwrap();
        fs::write(
            dir.path().join("packages/foo/package.json"),
            r#"{"name":"foo","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("packages/bar")).unwrap();
        fs::write(
            dir.path().join("packages/bar/package.json"),
            r#"{"name":"bar","version":"1.0.0"}"#,
        )
        .unwrap();

        let bytes_initial = collect_file_link_manifest_bytes(
            dir.path(),
            root_pkg,
            lpm_store::StoreVersion::from_env(),
        );
        assert!(
            !bytes_initial.is_empty(),
            "workspace member manifests must contribute to the install-hash buffer \
             even when no file:/link: dep is declared at the root",
        );
        // Both members must be referenced (their manifest contents
        // are folded in).
        let s = String::from_utf8_lossy(&bytes_initial).to_string();
        assert!(
            s.contains("\"foo\""),
            "foo's manifest content must be in buffer: {s}"
        );
        assert!(
            s.contains("\"bar\""),
            "bar's manifest content must be in buffer: {s}"
        );

        // Changing a member's own dependencies does not change the shared
        // workspace snapshot seen by unrelated importers (each member covers
        // its own dependencies in its own install hash).
        fs::write(
            dir.path().join("packages/foo/package.json"),
            r#"{"name":"foo","version":"1.0.0","dependencies":{"bar":"workspace:*"}}"#,
        )
        .unwrap();
        let bytes_after_dep_edit = collect_file_link_manifest_bytes(
            dir.path(),
            root_pkg,
            lpm_store::StoreVersion::from_env(),
        );
        assert_eq!(
            bytes_initial, bytes_after_dep_edit,
            "editing an unrelated member's own dependencies must not invalidate other importers",
        );

        // Editing a cross-importer-visible field (such as peerDependencies)
        // must still change the shared workspace snapshot.
        fs::write(
            dir.path().join("packages/foo/package.json"),
            r#"{"name":"foo","version":"1.0.0","peerDependencies":{"react":"^18.0.0"}}"#,
        )
        .unwrap();
        let bytes_after_peer_edit = collect_file_link_manifest_bytes(
            dir.path(),
            root_pkg,
            lpm_store::StoreVersion::from_env(),
        );
        assert_ne!(
            bytes_initial, bytes_after_peer_edit,
            "editing a workspace member's peerDependencies must invalidate the workspace snapshot",
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn editing_a_copied_folders_files_changes_freshness_only_under_a_virtual_store() {
        let dir = TempDir::new().unwrap();
        let local = make_dir_dep(dir.path(), "local", "1.0.0");
        fs::create_dir_all(local.join("lib")).unwrap();
        fs::write(local.join("lib/index.js"), "one").unwrap();
        let pkg = r#"{"dependencies":{"local":"file:./local"}}"#;
        let collect =
            |store_version| collect_file_link_manifest_bytes(dir.path(), pkg, store_version);

        let (v1_before, v2_before, v3_before) = (
            collect(lpm_store::StoreVersion::V1),
            collect(lpm_store::StoreVersion::V2),
            collect(lpm_store::StoreVersion::V3),
        );
        assert_eq!(collect(lpm_store::StoreVersion::V2), v2_before);
        fs::write(local.join("lib/index.js"), "two!").unwrap();

        assert_eq!(collect(lpm_store::StoreVersion::V1), v1_before);
        assert_ne!(collect(lpm_store::StoreVersion::V2), v2_before);
        assert_ne!(collect(lpm_store::StoreVersion::V3), v3_before);
    }

    #[test]
    fn copied_local_folders_follow_a_folders_file_dependencies_but_not_its_links_or_dev_dependencies()
     {
        let dir = TempDir::new().unwrap();
        let a = make_dir_dep(dir.path(), "a", "1.0.0");
        let _ = make_dir_dep(dir.path(), "b", "1.0.0");
        let _ = make_dir_dep(dir.path(), "c", "1.0.0");
        let _ = make_dir_dep(dir.path(), "d", "1.0.0");
        let _ = make_dir_dep(dir.path(), "e", "1.0.0");
        let _ = make_dir_dep(dir.path(), "linked", "1.0.0");
        fs::write(
            a.join("package.json"),
            r#"{"name":"a","version":"1.0.0","dependencies":{"b":"file:../b","linked":"link:../linked"},"devDependencies":{"c":"file:../c"}}"#,
        )
        .unwrap();
        let pkg = r#"{"dependencies":{"a":"file:./a","e":"link:./e"},"devDependencies":{"d":"file:./d"}}"#;
        let mut walked = Vec::new();
        walk_file_link_deps(
            dir.path(),
            pkg,
            0,
            3,
            &mut std::collections::HashSet::new(),
            &mut walked,
        );

        let canonical = |name: &str| dir.path().join(name).canonicalize().unwrap();
        assert_eq!(
            copied_local_folders(dir.path(), pkg, &walked),
            vec![canonical("a"), canonical("b"), canonical("d")]
        );
    }

    #[test]
    fn copied_local_folders_leave_out_workspace_members_and_the_folders_they_name() {
        let dir = TempDir::new().unwrap();
        let root_pkg = r#"{"name":"root","workspaces":["packages/*"],"dependencies":{"foo":"file:./packages/foo","own":"file:./vendor/own"}}"#;
        fs::write(dir.path().join("package.json"), root_pkg).unwrap();
        fs::create_dir_all(dir.path().join("packages/foo")).unwrap();
        fs::write(
            dir.path().join("packages/foo/package.json"),
            r#"{"name":"foo","version":"1.0.0","dependencies":{"theirs":"file:../../vendor/theirs"}}"#,
        )
        .unwrap();
        let vendor = dir.path().join("vendor");
        fs::create_dir_all(&vendor).unwrap();
        let _ = make_dir_dep(&vendor, "own", "1.0.0");
        let _ = make_dir_dep(&vendor, "theirs", "1.0.0");
        let mut walked = Vec::new();
        walk_file_link_deps(
            dir.path(),
            root_pkg,
            0,
            3,
            &mut std::collections::HashSet::new(),
            &mut walked,
        );

        assert_eq!(
            copied_local_folders(dir.path(), root_pkg, &walked),
            vec![vendor.join("own").canonicalize().unwrap()]
        );
    }

    fn snapshot_of(
        entries: &[(&str, &str)],
    ) -> crate::workspace_discovery_cache::WorkspaceFreshnessSnapshot {
        crate::workspace_discovery_cache::WorkspaceFreshnessSnapshot::from_normalized_entries(
            entries
                .iter()
                .map(|(path, content)| {
                    (std::path::PathBuf::from(path), content.as_bytes().to_vec())
                })
                .collect(),
        )
    }

    #[test]
    fn a_project_outside_a_workspace_copies_no_member() {
        assert!(!may_copy_workspace_members(
            r#"{"dependenciesMeta":{"lib":{"injected":true}}}"#,
            &snapshot_of(&[])
        ));
    }

    #[test]
    fn a_project_marking_a_dependency_injected_may_copy_a_member() {
        let snapshot = snapshot_of(&[("/ws/package.json", r#"{"workspaces":["*"]}"#)]);
        assert!(may_copy_workspace_members(
            r#"{"dependenciesMeta":{"lib":{"injected":true}}}"#,
            &snapshot
        ));
        assert!(may_copy_workspace_members(
            r#"{"dependenciesMeta":{"lib":{"\u0069njected":true}}}"#,
            &snapshot
        ));
        assert!(!may_copy_workspace_members(
            r#"{"dependencies":{"lib":"workspace:*"}}"#,
            &snapshot
        ));
    }

    #[test]
    fn a_workspace_root_setting_inject_workspace_packages_may_copy_a_member() {
        let manifest = r#"{"dependencies":{"lib":"workspace:*"}}"#;
        assert!(may_copy_workspace_members(
            manifest,
            &snapshot_of(&[(
                "/ws/package.json",
                r#"{"lpm":{"injectWorkspacePackages":true}}"#
            )])
        ));
        assert!(may_copy_workspace_members(
            manifest,
            &snapshot_of(&[("/ws/pnpm-workspace.yaml", "injectWorkspacePackages: true\n")])
        ));
        assert!(may_copy_workspace_members(
            manifest,
            &snapshot_of(&[(
                "/ws/pnpm-workspace.yaml",
                "\"inject\\x57orkspacePackages\": true\n"
            )])
        ));
    }

    #[test]
    fn a_member_naming_inject_workspace_packages_does_not_make_others_copy() {
        assert!(!may_copy_workspace_members(
            r#"{"dependencies":{"lib":"workspace:*"}}"#,
            &snapshot_of(&[
                ("/ws/package.json", r#"{"workspaces":["*"]}"#),
                ("/ws/lib", r#"{"lpm":{"injectWorkspacePackages":true}}"#),
            ])
        ));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn an_install_record_holds_the_folder_as_copied_not_as_edited_since() {
        let dir = TempDir::new().unwrap();
        let local = make_dir_dep(dir.path(), "local", "1.0.0");
        fs::write(local.join("index.js"), "one").unwrap();
        let pkg = r#"{"dependencies":{"local":"file:./local"}}"#;
        let store_version = lpm_store::StoreVersion::V2;
        let as_copied = lpm_store::v2::local_source_fingerprint(&local);
        note_copied_local_folder(dir.path(), &local, as_copied);
        let recorded =
            collect_installed_file_link_manifest_bytes(dir.path(), pkg, store_version).into_vec();
        assert_eq!(
            recorded,
            collect_file_link_manifest_bytes(dir.path(), pkg, store_version)
        );

        fs::write(local.join("index.js"), "edited while the install ran").unwrap();
        assert_eq!(
            collect_installed_file_link_manifest_bytes(dir.path(), pkg, store_version).into_vec(),
            recorded,
            "the record keeps the copied state"
        );
        assert_ne!(
            collect_file_link_manifest_bytes(dir.path(), pkg, store_version),
            recorded,
            "so the next check sees the edit"
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn each_projects_install_record_holds_its_own_copy_of_a_folder_both_copy() {
        let dir = TempDir::new().unwrap();
        let local = make_dir_dep(dir.path(), "local", "1.0.0");
        fs::write(local.join("index.js"), "one").unwrap();
        let pkg = r#"{"dependencies":{"local":"file:../local"}}"#;
        let store_version = lpm_store::StoreVersion::V2;
        let (first, second) = (dir.path().join("first"), dir.path().join("second"));
        for project in [&first, &second] {
            fs::create_dir_all(project).unwrap();
            fs::write(project.join("package.json"), pkg).unwrap();
        }

        // `first` copies the folder, it changes, then `second` copies it.
        note_copied_local_folder(
            &first,
            &local,
            lpm_store::v2::local_source_fingerprint(&local),
        );
        let first_as_copied = collect_file_link_manifest_bytes(&first, pkg, store_version);
        fs::write(local.join("index.js"), "edited between the two copies").unwrap();
        note_copied_local_folder(
            &second,
            &local,
            lpm_store::v2::local_source_fingerprint(&local),
        );

        assert_eq!(
            collect_installed_file_link_manifest_bytes(&first, pkg, store_version).into_vec(),
            first_as_copied,
            "the first project's record holds the copy it linked"
        );
        assert_eq!(
            collect_installed_file_link_manifest_bytes(&second, pkg, store_version).into_vec(),
            collect_file_link_manifest_bytes(&second, pkg, store_version),
            "the second project's record holds the copy it linked"
        );
        forget_copied_local_folders(&first);
        forget_copied_local_folders(&second);
    }

    #[test]
    fn a_copied_folder_without_a_fingerprint_never_repeats_its_freshness_bytes() {
        let copies = vec![(std::path::PathBuf::from("/folder"), None)];
        let mut first = Vec::new();
        let mut second = Vec::new();
        append_local_folder_copy_section(&mut first, &copies, None);
        append_local_folder_copy_section(&mut second, &copies, None);
        assert_ne!(first, second);
    }

    /// Round-6: when a member is ALSO referenced via `file:` from the
    /// root, dedupe by realpath — don't fold the same member's
    /// manifest in twice. Different shape than the previous test;
    /// guards against accidental double-counting.
    #[test]
    fn collect_file_link_manifest_bytes_dedupes_workspace_member_against_file_dep() {
        let dir = TempDir::new().unwrap();
        let root_pkg = r#"{"name":"root","workspaces":["packages/*"],"dependencies":{"foo":"file:./packages/foo"}}"#;
        fs::write(dir.path().join("package.json"), root_pkg).unwrap();
        fs::create_dir_all(dir.path().join("packages/foo")).unwrap();
        fs::write(
            dir.path().join("packages/foo/package.json"),
            r#"{"name":"foo","version":"1.0.0"}"#,
        )
        .unwrap();

        let bytes = collect_file_link_manifest_bytes(
            dir.path(),
            root_pkg,
            lpm_store::StoreVersion::from_env(),
        );
        let s = String::from_utf8_lossy(&bytes).to_string();
        // Foo must appear ONCE — once as file:, then deduped on the
        // workspace pass.
        let occurrences = s.matches(r#""name":"foo""#).count();
        assert_eq!(
            occurrences, 1,
            "workspace-member dedupe: foo's manifest must be in the buffer exactly once, \
             got {occurrences}: {s}",
        );
    }

    // ── D8c — layout-aware freshness gate ─────────────────
    //
    // These tests pin the contract that an upgrade-in-place user
    // (binary upgraded but `node_modules/` not wiped) does NOT
    // short-circuit the fast lane, regardless of which exit path the
    // up-to-date check takes (full-read or mtime fast path).

    #[test]
    fn legacy_layout_present_forces_install_via_full_read() {
        // Setup: an otherwise-up-to-date project that ALSO has the
        // legacy wrapper layout populated under node_modules/.lpm/.
        // The migration gate must fire and force `up_to_date = false`.
        let dir = setup_up_to_date_project();
        let p = dir.path();
        let _home = scoped_home_for(p);
        // Populate legacy wrapper root — this is what an
        // upgrade-in-place user's project looks like.
        fs::create_dir_all(p.join("node_modules/.lpm/express@4.22.1")).unwrap();
        let state = check_install_state(p);
        assert!(
            !state.up_to_date,
            "legacy layout populated must force install regardless of hash match"
        );
        assert!(state.hash.is_some());
    }

    #[test]
    fn legacy_layout_present_forces_install_via_mtime_fast_path() {
        // Same setup as above but with the v2 mtime line written so
        // `try_mtime_fast_path` would normally short-circuit. The
        // 61.3 gate inside try_mtime_fast_path returns None,
        // forcing fall-through to the slow path which then ALSO
        // bails via the migration gate.
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg_json = r#"{"dependencies":{"a":"^1.0.0"}}"#;
        let lock = "lock-content";
        fs::write(p.join("package.json"), pkg_json).unwrap();
        fs::write(p.join("lpm.lock"), lock).unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        fs::create_dir_all(p.join(".lpm")).unwrap();
        let hash = compute_install_hash(pkg_json, lock);
        // Use the real writer so the v6 mtime + linker lines are captured.
        write_install_hash(p, &hash, lpm_linker::LinkerMode::Isolated).unwrap();
        // Populate legacy layout AFTER write_install_hash so the
        // mtime check on node_modules vs hash file isn't the thing
        // that bails (we want the migration gate to be the bailing
        // signal). Re-touch hash file mtime forward so the
        // node-modules-newer-than-hash path doesn't fire either.
        fs::create_dir_all(p.join("node_modules/.lpm/express@4.22.1")).unwrap();

        let state = check_install_state(p);
        assert!(
            !state.up_to_date,
            "mtime fast path must bail when legacy layout is populated"
        );
    }

    #[test]
    fn empty_legacy_dir_does_not_force_install() {
        // An empty `node_modules/.lpm/` (e.g., from a partial wipe
        // or an initial cleanup_stale_entries call) is NOT
        // sufficient evidence of a legacy install. The gate only
        // fires when the legacy root is non-empty.
        //
        // Test layout: pre-create the empty `.lpm/` BEFORE the
        // setup helper writes the hash so `node_modules` mtime ≤
        // hash mtime; otherwise the standard external-modification
        // check trips first and we never reach the migration gate.
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg_json = r#"{"dependencies":{"a":"^1.0.0"}}"#;
        fs::write(p.join("package.json"), pkg_json).unwrap();
        let lock = write_test_lockfile(p);
        fs::create_dir_all(p.join("node_modules")).unwrap();
        // Empty `.lpm/` dir created before hash write.
        fs::create_dir_all(p.join("node_modules/.lpm")).unwrap();
        fs::create_dir_all(p.join(".lpm")).unwrap();
        let hash = compute_install_hash(pkg_json, &lock);
        fs::write(
            p.join(".lpm").join("install-hash"),
            current_hash_file(&hash),
        )
        .unwrap();

        let state = check_install_state(p);
        assert!(state.up_to_date, "empty legacy dir must not gate install");
    }

    /// Populated v1 wrapper state is stale whenever a virtual-store version is
    /// selected, even if the manifest and lockfile hash still match.
    #[test]
    fn populated_v1_wrappers_force_virtual_store_migration_on_default() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg_json = r#"{"dependencies":{"a":"^1.0.0"}}"#;
        fs::write(p.join("package.json"), pkg_json).unwrap();
        fs::write(p.join("lpm.lock"), "lock-content").unwrap();
        fs::create_dir_all(p.join("node_modules")).unwrap();
        fs::create_dir_all(p.join(".lpm/wrappers/express@4.22.1")).unwrap();
        let hash = compute_install_hash(pkg_json, "lock-content");
        fs::write(p.join(".lpm").join("install-hash"), &hash).unwrap();

        let state = check_install_state(p);
        assert!(
            !state.up_to_date,
            "v1 wrappers under the virtual-store default must trigger migration"
        );
    }

    #[test]
    fn selected_store_version_controls_v1_layout_migration_without_rereading_environment() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let pkg_json = r#"{"dependencies":{"a":"^1.0.0"}}"#;
        fs::write(p.join("package.json"), pkg_json).unwrap();
        let lock = write_test_lockfile(p);
        fs::create_dir_all(p.join("node_modules")).unwrap();
        fs::create_dir_all(p.join(".lpm/hoisted")).unwrap();
        let hash = compute_install_hash(pkg_json, &lock);
        fs::write(p.join(".lpm/install-hash"), current_hash_file(&hash)).unwrap();

        let v1 = check_install_state_with_linker_integrity_and_dependency_engine(
            p,
            pkg_json,
            lpm_linker::LinkerMode::default(),
            ObjectIntegrityPolicy::Source,
            "none",
            lpm_store::StoreVersion::V1,
        );
        let v2 = check_install_state_with_linker_integrity_and_dependency_engine(
            p,
            pkg_json,
            lpm_linker::LinkerMode::default(),
            ObjectIntegrityPolicy::Source,
            "none",
            lpm_store::StoreVersion::V2,
        );
        let v3 = check_install_state_with_linker_integrity_and_dependency_engine(
            p,
            pkg_json,
            lpm_linker::LinkerMode::default(),
            ObjectIntegrityPolicy::Source,
            "none",
            lpm_store::StoreVersion::V3,
        );

        assert_eq!(v1.hash.as_deref(), Some(hash.as_str()));
        assert!(v1.up_to_date, "explicit v1 keeps its rollback layout valid");
        assert!(!v2.up_to_date, "v2 must migrate the same legacy v1 layout");
        assert!(!v3.up_to_date, "v3 must migrate the same legacy v1 layout");
    }

    #[cfg(unix)]
    #[test]
    fn selected_virtual_store_version_invalidates_links_to_the_other_store() {
        let dir = TempDir::new().unwrap();
        let lpm_home = dir.path().join("lpm-home");
        let _home =
            crate::test_env::ScopedEnv::set([("LPM_HOME", lpm_home.as_os_str().to_owned())]);
        let lpm_root = lpm_common::LpmRoot::from_dir(&lpm_home);

        for (actual, selected, project_name) in [
            (
                lpm_store::StoreVersion::V3,
                lpm_store::StoreVersion::V2,
                "v3-to-v2",
            ),
            (
                lpm_store::StoreVersion::V2,
                lpm_store::StoreVersion::V3,
                "v2-to-v3",
            ),
        ] {
            let project = dir.path().join(project_name);
            let package_json = r#"{"dependencies":{"a":"^1.0.0"}}"#;
            fs::create_dir_all(project.join("node_modules")).unwrap();
            fs::create_dir_all(project.join(".lpm")).unwrap();
            fs::write(project.join("package.json"), package_json).unwrap();
            let lock = write_test_lockfile(&project);

            let store = lpm_store::v2::Store::from_lpm_root_for_version(&lpm_root, actual);
            let target = store.paths().links_root().join("entry/node_modules/a");
            fs::create_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&target, project.join("node_modules/a")).unwrap();

            let hash = compute_install_hash(package_json, &lock);
            write_install_hash(&project, &hash, lpm_linker::LinkerMode::Isolated).unwrap();

            let state = check_install_state_with_linker_integrity_and_dependency_engine(
                &project,
                package_json,
                lpm_linker::LinkerMode::Isolated,
                ObjectIntegrityPolicy::Source,
                "none",
                selected,
            );

            assert!(
                !state.up_to_date,
                "selecting {selected} must relink a project that still points into {actual}"
            );
        }
    }

    #[test]
    fn ci_subcommand_qualifies_for_frozen_sync_fast_lane_without_install_only_flags() {
        use crate::commands::install::FrozenLockfileMode;

        assert_eq!(
            fast_lane_mode_from_args(&["ci"]),
            Some(FastLaneMode {
                json: false,
                timing: false,
                frozen_lockfile: FrozenLockfileMode::Always,
                no_skills: false,
                min_release_age: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode: None,
                before: None,
                linker: None,
                no_engine_strict: false,
                no_audit_after_install: false,
            })
        );
        assert_eq!(
            fast_lane_mode_from_args(&["ci", "--no-skills", "--no-security-summary"]),
            Some(FastLaneMode {
                json: false,
                timing: false,
                frozen_lockfile: FrozenLockfileMode::Always,
                no_skills: true,
                min_release_age: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode: None,
                before: None,
                linker: None,
                no_engine_strict: false,
                no_audit_after_install: false,
            })
        );
        // `lpm ci --json` must fall through to emit the full JSON envelope.
        assert_eq!(
            fast_lane_mode_from_args(&["--json", "ci", "--no-skills", "--no-security-summary"]),
            None
        );
        assert_eq!(fast_lane_mode_from_args(&["ci", "--timing"]), None);
        assert_eq!(fast_lane_mode_from_args(&["ci", "--frozen-lockfile"]), None);
        assert_eq!(
            fast_lane_mode_from_args(&["ci", "--no-frozen-lockfile"]),
            None
        );

        let _env = crate::test_env::ScopedEnv::update([(
            "NODE_ENV",
            Some(std::ffi::OsString::from("production")),
        )]);
        assert!(
            fast_lane_mode_from_argv(&[
                std::ffi::OsString::from("lpm"),
                std::ffi::OsString::from("install"),
            ])
            .is_some(),
            "NODE_ENV=production must keep qualifying bare installs on the sync fast lane"
        );
        assert!(
            crate::commands::install::manifest_content_has_dev_dependencies(
                "\u{feff}{\"name\":\"bom-app\",\"devDependencies\":{\"chalk\":\"^5.0.0\"}}",
            ),
            "UTF-8 BOM prefixed package.json with devDependencies must be detected"
        );
        assert!(
            !crate::commands::install::manifest_content_has_dev_dependencies(
                "\u{feff}{\"name\":\"bom-app\",\"devDependencies\":{}}",
            ),
            "UTF-8 BOM prefixed package.json with empty devDependencies must return false"
        );
    }

    #[test]
    fn sync_noop_proof_line_round_trips_and_rejects_malformed_entries() {
        let pkg_digest = sync_noop_content_digest_hex(b"{\"name\":\"app\"}");
        let lock_digest = sync_noop_content_digest_hex(b"[metadata]\nlockfile-version = 10\n");
        let input = SyncNoopLockfileProofInput {
            pkg_digest: pkg_digest.clone(),
            lock_digest: lock_digest.clone(),
            lockfile_eligible: true,
            has_node_engines: true,
            auto_install_peers: false,
            frozen_ok: true,
            routes_fingerprint: "0123456789abcdef".to_string(),
            pkg_stamp: Some(SyncNoopFileStamp {
                len: 14,
                mtime_ns: 1_700_000_000_000_000_000,
                ctime_ns: 1_700_000_000_000_000_000,
                dev: 7,
                ino: 42,
            }),
            lock_stamp: Some(SyncNoopFileStamp {
                len: 128,
                mtime_ns: 1_700_000_000_000_000_000,
                ctime_ns: 1_700_000_000_000_000_000,
                dev: 7,
                ino: 43,
            }),
        };
        let proof = SyncNoopLockfileProof::from_input(&input);
        let state = format!("hash\nf:{}\n", proof.format_line_value());
        assert_eq!(SyncNoopLockfileProof::parse_from_state(&state), Some(proof));

        // Legacy v2 proofs without file stamps continue to parse cleanly.
        let v = lpm_lockfile::LOCKFILE_VERSION;
        let legacy_v2 = format!("hash\nf:v2:{v}:{pkg_digest}:{lock_digest}:0b:0123456789abcdef\n");
        let parsed_v2 =
            SyncNoopLockfileProof::parse_from_state(&legacy_v2).expect("v2 proof must still parse");
        assert_eq!(parsed_v2.pkg_stamp, None);
        assert_eq!(parsed_v2.lock_stamp, None);
        let wrong_version = format!(
            "hash\nf:v2:{}:{pkg_digest}:{lock_digest}:0b:0123456789abcdef\n",
            v + 1
        );
        let unknown_flags =
            format!("hash\nf:v2:{v}:{pkg_digest}:{lock_digest}:1b:0123456789abcdef\n");
        let short_routes = format!("hash\nf:v2:{v}:{pkg_digest}:{lock_digest}:0b:short\n");
        let upper_routes =
            format!("hash\nf:v2:{v}:{pkg_digest}:{lock_digest}:0b:0123456789ABCDEF\n");
        let dup_line = format!(
            "hash\nf:v2:{v}:{pkg_digest}:{lock_digest}:0b:0123456789abcdef\nf:v2:{v}:{pkg_digest}:{lock_digest}:0b:0123456789abcdef\n"
        );
        for malformed in [
            "hash\nf:v1:128:4096:0b:0123456789abcdef\n",
            wrong_version.as_str(),
            unknown_flags.as_str(),
            short_routes.as_str(),
            upper_routes.as_str(),
            dup_line.as_str(),
        ] {
            assert_eq!(
                SyncNoopLockfileProof::parse_from_state(malformed),
                None,
                "malformed proof must be ignored: {malformed:?}"
            );
        }
    }

    #[test]
    fn descriptor_stamp_rejects_fd_vs_path_identity_mismatch_and_symlinked_files() {
        let fd_stamp = SyncNoopFileStamp {
            len: 32,
            mtime_ns: 1_700_000_000_000_000_000,
            ctime_ns: 1_700_000_000_000_000_000,
            dev: 1,
            ino: 100,
        };
        let other_ino = SyncNoopFileStamp {
            ino: 101,
            ..fd_stamp
        };
        let other_dev = SyncNoopFileStamp { dev: 2, ..fd_stamp };
        assert_eq!(
            verified_descriptor_stamp(Some(fd_stamp), Some(fd_stamp), Some(fd_stamp), 32),
            Some(fd_stamp)
        );
        assert_eq!(
            verified_descriptor_stamp(Some(fd_stamp), Some(fd_stamp), Some(other_ino), 32),
            None,
            "path inode mismatch against the opened descriptor must drop the stamp"
        );
        assert_eq!(
            verified_descriptor_stamp(Some(fd_stamp), Some(other_dev), Some(fd_stamp), 32),
            None,
            "post-read descriptor change must drop the stamp"
        );
        assert_eq!(
            verified_descriptor_stamp(Some(fd_stamp), Some(fd_stamp), Some(fd_stamp), 31),
            None,
            "byte length mismatch must drop the stamp"
        );

        #[cfg(unix)]
        {
            let dir = TempDir::new().unwrap();
            let real = dir.path().join("real.json");
            let link = dir.path().join("link.json");
            fs::write(&real, br#"{"name":"linked"}"#).unwrap();
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let (bytes, stamp) =
                read_regular_file_capped_with_stamp(&link, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
                    .unwrap();
            assert_eq!(bytes, br#"{"name":"linked"}"#);
            assert_eq!(
                stamp, None,
                "symlinked file must remain readable without receiving a regular-file stamp"
            );
        }
    }

    #[tokio::test]
    async fn cached_workspace_freshness_snapshot_matches_uncached_file_link_manifest_bytes() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::write(
            root.join("package.json"),
            r#"{"name":"root","workspaces":["packages/*"],"scripts":{"dev":"vite"}}"#,
        )
        .unwrap();
        let member_a = root.join("packages/a");
        let member_b = root.join("packages/b");
        let external = root.join("vendor-local");
        fs::create_dir_all(&member_a).unwrap();
        fs::create_dir_all(&member_b).unwrap();
        fs::create_dir_all(&external).unwrap();

        let pkg_a = r#"{"name":"a","version":"1.0.0","scripts":{"build":"tsc"}}"#;
        let pkg_b = r#"{"name":"b","version":"1.0.0","dependencies":{"vendor-local":"file:../../vendor-local","a":"file:../a"}}"#;
        fs::write(member_a.join("package.json"), pkg_a).unwrap();
        fs::write(member_b.join("package.json"), pkg_b).unwrap();
        fs::write(
            external.join("package.json"),
            r#"{"name":"vendor-local","version":"0.1.0","scripts":{"test":"vitest"}}"#,
        )
        .unwrap();

        let uncached_a =
            collect_file_link_manifest_bytes(&member_a, pkg_a, lpm_store::StoreVersion::from_env());
        let uncached_b =
            collect_file_link_manifest_bytes(&member_b, pkg_b, lpm_store::StoreVersion::from_env());

        let workspace =
            std::sync::Arc::new(lpm_workspace::discover_workspace(root).unwrap().unwrap());
        let freshness_cache = std::sync::Arc::new(
            crate::workspace_discovery_cache::WorkspaceFreshnessCache::default(),
        );

        crate::workspace_discovery_cache::scope(workspace, None, freshness_cache, async {
            let shared_a = collect_file_link_manifest_bytes_shared(
                &member_a,
                pkg_a,
                lpm_store::StoreVersion::from_env(),
            );
            assert!(
                matches!(shared_a, FileLinkManifestBytes::Shared(_)),
                "member without file:/link: specs must borrow the cached workspace snapshot"
            );
            assert_eq!(shared_a.as_ref(), uncached_a.as_slice());

            let shared_b = collect_file_link_manifest_bytes_shared(
                &member_b,
                pkg_b,
                lpm_store::StoreVersion::from_env(),
            );
            assert_eq!(shared_b.as_ref(), uncached_b.as_slice());
        })
        .await;
    }

    #[test]
    fn sync_noop_stamp_rejects_future_wall_clock_for_same_tick_healing() {
        let future_mtime = SyncNoopFileStamp {
            len: 16,
            mtime_ns: 2_000,
            ctime_ns: 1_000,
            dev: 1,
            ino: 10,
        };
        assert!(!future_mtime.is_strictly_older_than_wall_clock(1_500));
        assert!(!future_mtime.is_strictly_older_than_wall_clock(2_000));
        assert!(future_mtime.is_strictly_older_than_wall_clock(2_001));

        #[cfg(unix)]
        {
            let future_ctime = SyncNoopFileStamp {
                len: 16,
                mtime_ns: 1_000,
                ctime_ns: 2_000,
                dev: 1,
                ino: 10,
            };
            assert!(!future_ctime.is_strictly_older_than_wall_clock(1_500));
            assert!(!future_ctime.is_strictly_older_than_wall_clock(2_000));
            assert!(future_ctime.is_strictly_older_than_wall_clock(2_001));
        }
    }

    #[test]
    fn backfill_install_hash_sync_noop_proof_aborts_when_header_changed_concurrently() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join(".lpm")).unwrap();
        let hash_path = root.join(".lpm/install-hash");
        let original = "hash_a\nm:100:200\n";
        fs::write(&hash_path, original).unwrap();
        let (_, real_stamp) = read_text_regular_file_capped_with_stamp(
            &hash_path,
            lpm_common::STATE_FILE_SIZE_CAP_BYTES,
        )
        .unwrap();

        let input = SyncNoopLockfileProofInput {
            pkg_digest: sync_noop_content_digest_hex(b"{}"),
            lock_digest: sync_noop_content_digest_hex(b""),
            lockfile_eligible: true,
            has_node_engines: false,
            auto_install_peers: false,
            frozen_ok: true,
            routes_fingerprint: "0123456789abcdef".to_string(),
            pkg_stamp: None,
            lock_stamp: None,
        };

        let stale_hash = backfill_install_hash_sync_noop_proof_with_refresh(
            root,
            &input,
            true,
            Some(("hash_other", "m:100:200", real_stamp)),
        )
        .unwrap();
        assert!(!stale_hash, "hash line mismatch must abort backfill");
        assert_eq!(fs::read_to_string(&hash_path).unwrap(), original);

        let wrong_stamp = SyncNoopFileStamp {
            len: 999,
            mtime_ns: 1,
            ctime_ns: 1,
            dev: 1,
            ino: 1,
        };
        let stale_stamp = backfill_install_hash_sync_noop_proof_with_refresh(
            root,
            &input,
            true,
            Some(("hash_a", "m:100:200", Some(wrong_stamp))),
        )
        .unwrap();
        assert!(!stale_stamp, "stamp mismatch must abort backfill");
        assert_eq!(fs::read_to_string(&hash_path).unwrap(), original);

        let applied = backfill_install_hash_sync_noop_proof_with_refresh(
            root,
            &input,
            true,
            Some(("hash_a", "m:100:200", real_stamp)),
        )
        .unwrap();
        assert!(applied, "matching header and stamp must allow backfill");
        assert!(
            SyncNoopLockfileProof::parse_from_state(&fs::read_to_string(&hash_path).unwrap())
                .is_some()
        );
    }

    #[test]
    fn check_install_state_with_lockfile_detects_same_mtime_lockfile_edit() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let pkg = r#"{"name":"app","version":"1.0.0"}"#;
        fs::write(root.join("package.json"), pkg).unwrap();
        fs::create_dir_all(root.join("node_modules")).unwrap();

        let original_lock = lpm_lockfile::Lockfile::new();
        let original_toml = original_lock.to_toml().unwrap();
        let lock_path = root.join(lpm_lockfile::LOCKFILE_NAME);
        fs::write(&lock_path, &original_toml).unwrap();
        let original_mtime = fs::metadata(&lock_path).unwrap().modified().unwrap();

        let hash_context = InstallHashContext {
            dependency_engine_key: "none",
            security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
        };
        let platform = PlatformTuple::current();
        let original_hash = compute_install_hash_v10(
            pkg,
            &original_toml,
            &[],
            lpm_linker::LinkerMode::Isolated,
            ObjectIntegrityPolicy::Source,
            &platform,
            hash_context,
        );
        write_install_hash_with_known_runtime_state(
            root,
            &original_hash,
            lpm_linker::LinkerMode::Isolated,
            ObjectIntegrityPolicy::Source,
            &platform,
            hash_context.dependency_engine_key,
            KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: hash_context.security_analysis_policy,
                sync_noop_proof: None,
                release_age_policy_key: None,
                security_verification_key: None,
                libc_answers_key: None,
            },
        )
        .unwrap();

        let mut edited_lock = lpm_lockfile::Lockfile::new();
        edited_lock.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: std::collections::BTreeMap::from([(
                    "left-pad".to_string(),
                    "1.3.0".to_string(),
                )]),
                ..Default::default()
            },
        );
        let edited_toml = edited_lock.to_toml().unwrap();
        fs::write(&lock_path, &edited_toml).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&lock_path)
            .unwrap()
            .set_modified(original_mtime)
            .unwrap();

        let loaded = lpm_lockfile::ProjectLockfile {
            path: lock_path,
            importer: ".".to_string(),
            content: edited_toml,
            lockfile: edited_lock,
            workspace_root: None,
        };
        let state = check_install_state_with_lockfile(
            root,
            pkg,
            &loaded,
            lpm_linker::LinkerMode::Isolated,
            ObjectIntegrityPolicy::Source,
            lpm_store::StoreVersion::V2,
            hash_context,
        );
        assert!(
            !state.up_to_date,
            "explicitly loaded lockfile check must verify content hash even when mtime is unchanged"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_regular_file_capped_with_stamp_rejects_symlink_to_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("manifest.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

        let link = dir.path().join("package.json");
        std::os::unix::fs::symlink(&fifo, &link).unwrap();

        let result =
            read_regular_file_capped_with_stamp(&link, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES);
        assert!(
            result.is_err(),
            "symlink to FIFO must fail immediately instead of blocking"
        );
    }

    #[test]
    fn backfill_install_hash_sync_noop_proof_skips_when_project_install_lock_is_held() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join(".lpm")).unwrap();
        let hash_path = root.join(".lpm/install-hash");
        let original = "hash_a\nm:100:200\n";
        fs::write(&hash_path, original).unwrap();
        let (_, real_stamp) = read_text_regular_file_capped_with_stamp(
            &hash_path,
            lpm_common::STATE_FILE_SIZE_CAP_BYTES,
        )
        .unwrap();

        let lock_path = lpm_common::project_install_lock(root);
        let _install_lock = lpm_common::acquire_exclusive_lock(&lock_path).unwrap();

        let input = SyncNoopLockfileProofInput {
            pkg_digest: sync_noop_content_digest_hex(b"{}"),
            lock_digest: sync_noop_content_digest_hex(b""),
            lockfile_eligible: true,
            has_node_engines: false,
            auto_install_peers: false,
            frozen_ok: true,
            routes_fingerprint: "0123456789abcdef".to_string(),
            pkg_stamp: None,
            lock_stamp: None,
        };
        let applied = backfill_install_hash_sync_noop_proof_with_refresh(
            root,
            &input,
            true,
            Some(("hash_a", "m:100:200", real_stamp)),
        )
        .unwrap();
        assert!(
            !applied,
            "proof backfill must skip when another install holds the project install lock"
        );
        assert_eq!(fs::read_to_string(&hash_path).unwrap(), original);
    }

    #[test]
    fn malformed_verified_stamp_line_rejects_mtime_fast_path_while_absent_stays_compatible() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let pkg_path = root.join("package.json");
        let lock_path = root.join("lpm.lock");
        let pkg = r#"{"name":"stamp-parse","version":"1.0.0"}"#;
        fs::write(&pkg_path, pkg).unwrap();
        fs::write(&lock_path, "lockfile_version = 13\n").unwrap();
        fs::create_dir_all(root.join("node_modules")).unwrap();
        fs::create_dir_all(root.join(".lpm")).unwrap();

        let pkg_stamp = read_text_regular_file_capped_with_stamp(
            &pkg_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .unwrap()
        .1
        .expect("package.json stamp");
        let lock_stamp = read_text_regular_file_capped_with_stamp(
            &lock_path,
            lpm_common::STATE_FILE_SIZE_CAP_BYTES,
        )
        .unwrap()
        .1
        .expect("lpm.lock stamp");
        let hash_context = InstallHashContext {
            security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
            dependency_engine_key: "none",
        };
        let platform = PlatformTuple::current();
        write_install_hash_with_known_runtime_state_and_mtime_policy(
            root,
            "fakehash",
            lpm_linker::LinkerMode::Isolated,
            ObjectIntegrityPolicy::Source,
            &platform,
            hash_context.dependency_engine_key,
            KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: hash_context.security_analysis_policy,
                sync_noop_proof: None,
                release_age_policy_key: None,
                security_verification_key: None,
                libc_answers_key: None,
            },
            InstallHashMtimePolicy::Verified {
                pkg_stamp,
                lock_stamp: Some(lock_stamp),
            },
        )
        .unwrap();

        let hash_file = root.join(".lpm/install-hash");
        let saved = fs::read_to_string(&hash_file).unwrap();
        assert!(
            saved.lines().any(|line| line.starts_with("t:")),
            "verified save must write a t: stamp line"
        );
        // Valid t: line hits the fast path directly.
        assert!(
            try_mtime_fast_path_with_cached_content(
                root,
                &lock_path,
                pkg,
                Some(&saved),
                lpm_linker::LinkerMode::Isolated,
                ObjectIntegrityPolicy::Source,
                &platform,
                lpm_store::StoreVersion::V2,
                hash_context,
            )
            .is_some(),
            "unchanged files with valid t: stamp must hit mtime fast path"
        );

        // Legacy install-hash with NO t: line stays compatible.
        let without_t: String = saved
            .lines()
            .filter(|line| !line.starts_with("t:"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(
            try_mtime_fast_path_with_cached_content(
                root,
                &lock_path,
                pkg,
                Some(&without_t),
                lpm_linker::LinkerMode::Isolated,
                ObjectIntegrityPolicy::Source,
                &platform,
                lpm_store::StoreVersion::V2,
                hash_context,
            )
            .is_some(),
            "legacy install-hash without t: line must remain eligible for mtime fast path"
        );

        // A present-but-malformed t: line must force slow-path verification.
        let malformed_t: String = saved
            .lines()
            .map(|line| {
                if line.starts_with("t:") {
                    "t:corrupted\n".to_string()
                } else {
                    format!("{line}\n")
                }
            })
            .collect();
        assert!(
            try_mtime_fast_path_with_cached_content(
                root,
                &lock_path,
                pkg,
                Some(&malformed_t),
                lpm_linker::LinkerMode::Isolated,
                ObjectIntegrityPolicy::Source,
                &platform,
                lpm_store::StoreVersion::V2,
                hash_context,
            )
            .is_none(),
            "malformed t: line must not silently fall back to mtime-only freshness"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cache_write_freshness_rejects_dangling_symlink_foreign_dir_and_missing_bin() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let nm = root.join("node_modules");
        let store_entry = nm.join(".lpm/semver@7.0.0+abc/node_modules/semver");
        fs::create_dir_all(store_entry.join("bin")).unwrap();
        fs::write(
            store_entry.join("package.json"),
            r#"{"name":"semver","version":"7.0.0","bin":{"semver":"bin/semver.js"}}"#,
        )
        .unwrap();
        fs::write(store_entry.join("bin/semver.js"), "#!/usr/bin/env node\n").unwrap();
        fs::create_dir_all(nm.join(".bin")).unwrap();
        std::os::unix::fs::symlink("../semver/bin/semver.js", nm.join(".bin/semver")).unwrap();
        std::os::unix::fs::symlink(&store_entry, nm.join("semver")).unwrap();
        let manifest = lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "project-local-v2".into(),
            linker_mode: "isolated".into(),
            strict_hoist: false,
            virtual_store_rel: Some(".".into()),
            root_entries: ["semver".to_string()].into_iter().collect(),
            store_keys: ["semver@7.0.0+abc".to_string()].into_iter().collect(),
            bin_shims: Some(vec!["semver".to_string()]),
            packages_owner: None,
        };
        manifest.write_atomic(root).unwrap();

        assert!(node_modules_entries_intact_after_cache_write(
            root, &nm, None
        ));

        // Legacy manifest lacking `bin_shims` must fail intactness so a relink records shims.
        let mut legacy_manifest = manifest.clone();
        legacy_manifest.bin_shims = None;
        legacy_manifest.write_atomic(root).unwrap();
        assert!(!node_modules_entries_intact_after_cache_write(
            root, &nm, None
        ));
        manifest.write_atomic(root).unwrap();

        // Dangling .bin symlink must invalidate freshness.
        fs::remove_file(nm.join(".bin/semver")).unwrap();
        std::os::unix::fs::symlink("../semver/bin/does-not-exist.js", nm.join(".bin/semver"))
            .unwrap();
        assert!(!node_modules_entries_intact_after_cache_write(
            root, &nm, None
        ));

        // Symlinked .bin directory must invalidate freshness.
        let external_bin = root.join("external-bin");
        fs::create_dir_all(&external_bin).unwrap();
        fs::write(external_bin.join("semver"), "#!/usr/bin/env node\n").unwrap();
        fs::remove_dir_all(nm.join(".bin")).unwrap();
        std::os::unix::fs::symlink(&external_bin, nm.join(".bin")).unwrap();
        assert!(!node_modules_entries_intact_after_cache_write(
            root, &nm, None
        ));
        fs::remove_file(nm.join(".bin")).unwrap();

        // Removing .bin must invalidate freshness when manifest records bin_shims.
        assert!(!node_modules_entries_intact_after_cache_write(
            root, &nm, None
        ));
        fs::create_dir_all(nm.join(".bin")).unwrap();
        std::os::unix::fs::symlink("../semver/bin/semver.js", nm.join(".bin/semver")).unwrap();
        assert!(node_modules_entries_intact_after_cache_write(
            root, &nm, None
        ));

        // Replacing root symlink with a real directory must invalidate freshness.
        fs::remove_file(nm.join("semver")).unwrap();
        fs::create_dir_all(nm.join("semver")).unwrap();
        assert!(!node_modules_entries_intact_after_cache_write(
            root, &nm, None
        ));

        // Replacing with a dangling symlink must invalidate freshness.
        fs::remove_dir_all(nm.join("semver")).unwrap();
        std::os::unix::fs::symlink(root.join("missing-target"), nm.join("semver")).unwrap();
        assert!(!node_modules_entries_intact_after_cache_write(
            root, &nm, None
        ));

        // Replacing with a valid symlink pointing outside the virtual store must invalidate freshness.
        let external_fork = root.join("fork");
        fs::create_dir_all(&external_fork).unwrap();
        fs::remove_file(nm.join("semver")).unwrap();
        std::os::unix::fs::symlink(&external_fork, nm.join("semver")).unwrap();
        assert!(!node_modules_entries_intact_after_cache_write(
            root, &nm, None
        ));
    }

    #[cfg(unix)]
    #[test]
    fn cache_write_freshness_rejects_escaping_or_symlinked_virtual_store_rel() {
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("outside");
        let root = temp.path().join("project");
        let nm = root.join("node_modules");
        let escaping_store = outside.join("node_modules/.lpm");
        let store_entry = escaping_store.join("a@1.0.0/node_modules/a");
        fs::create_dir_all(&store_entry).unwrap();
        fs::create_dir_all(nm.join(".lpm")).unwrap();
        std::os::unix::fs::symlink(&store_entry, nm.join("a")).unwrap();

        let escaping_manifest = lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "project-local-v2".into(),
            linker_mode: "isolated".into(),
            strict_hoist: false,
            virtual_store_rel: Some("../../../outside/node_modules/.lpm".into()),
            root_entries: ["a".to_string()].into_iter().collect(),
            store_keys: ["a@1.0.0".to_string()].into_iter().collect(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        };
        escaping_manifest.write_atomic(&root).unwrap();
        assert!(
            !node_modules_entries_intact_after_cache_write(&root, &nm, None),
            "escaping virtual_store_rel must be rejected"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cache_write_freshness_skips_self_ref_bin_check_and_allows_linked_directory_store_entries() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("project");
        let external_lib = temp.path().join("external-lib");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&external_lib).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"my-cli","version":"1.0.0","bin":{"my-cli":"bin/cli.js"}}"#,
        )
        .unwrap();
        fs::write(
            external_lib.join("package.json"),
            r#"{"name":"local-lib","version":"1.0.0"}"#,
        )
        .unwrap();

        let nm = root.join("node_modules");
        let store_key_nm = nm.join(".lpm/local-lib@1.0.0+abc/node_modules");
        fs::create_dir_all(&store_key_nm).unwrap();
        std::os::unix::fs::symlink(&external_lib, store_key_nm.join("local-lib")).unwrap();
        std::os::unix::fs::symlink(
            ".lpm/local-lib@1.0.0+abc/node_modules/local-lib",
            nm.join("local-lib"),
        )
        .unwrap();
        std::os::unix::fs::symlink("..", nm.join("my-cli")).unwrap();

        let manifest = lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "project-local-v2".into(),
            linker_mode: "isolated".into(),
            strict_hoist: false,
            virtual_store_rel: Some(".".into()),
            root_entries: ["local-lib".to_string(), "my-cli".to_string()]
                .into_iter()
                .collect(),
            store_keys: ["local-lib@1.0.0+abc".to_string()].into_iter().collect(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        };
        manifest.write_atomic(&root).unwrap();

        assert!(
            node_modules_entries_intact_after_cache_write(&root, &nm, None),
            "project self-ref declaring bin without .bin and LinkedDirectory store entry must remain fresh"
        );

        // Repointing a non-self dependency to project_dir must fail.
        fs::remove_file(nm.join("local-lib")).unwrap();
        std::os::unix::fs::symlink("..", nm.join("local-lib")).unwrap();
        assert!(
            !node_modules_entries_intact_after_cache_write(&root, &nm, None),
            "dependency symlink repointed to project_dir must not pass as a self-reference"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cache_write_freshness_skips_store_key_walk_until_store_root_mtime_advances() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let nm = root.join("node_modules");
        let store_root = nm.join(".lpm");
        let direct_entry = store_root.join("a@1.0.0/node_modules/a");
        fs::create_dir_all(&direct_entry).unwrap();
        std::os::unix::fs::symlink(".lpm/a@1.0.0/node_modules/a", nm.join("a")).unwrap();

        // Include a missing transitive key in the manifest so we can prove
        // whether the store_keys walk executed based on store_root vs hash mtime.
        let manifest = lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "project-local-v2".into(),
            linker_mode: "isolated".into(),
            strict_hoist: false,
            virtual_store_rel: Some(".".into()),
            root_entries: ["a".to_string()].into_iter().collect(),
            store_keys: [
                "a@1.0.0".to_string(),
                "transitive-deleted@1.0.0".to_string(),
            ]
            .into_iter()
            .collect(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        };
        manifest.write_atomic(root).unwrap();

        let store_mtime = fs::metadata(&store_root).unwrap().modified().unwrap();
        let newer_hash_mtime = store_mtime + std::time::Duration::from_secs(10);
        assert!(
            node_modules_entries_intact_after_cache_write(root, &nm, Some(newer_hash_mtime)),
            "unmodified store_root (mtime <= hash_mtime) must skip walking manifest.store_keys"
        );

        let older_hash_mtime = store_mtime
            .checked_sub(std::time::Duration::from_secs(10))
            .unwrap();
        assert!(
            !node_modules_entries_intact_after_cache_write(root, &nm, Some(older_hash_mtime)),
            "modified store_root (mtime > hash_mtime) must walk manifest.store_keys and catch missing keys"
        );
    }

    #[cfg(unix)]
    #[test]
    fn owned_package_symlinks_broken_catches_dangling_dependency_even_when_self_ref_is_intact() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let nm = root.join("node_modules");
        fs::create_dir_all(nm.join(".lpm")).unwrap();
        let real_target = root.join("store-entry");
        fs::create_dir_all(&real_target).unwrap();

        // Intact self-ref symlink alongside a dependency symlink.
        std::os::unix::fs::symlink(root, nm.join("aaa-self")).unwrap();
        std::os::unix::fs::symlink(&real_target, nm.join("ok-pkg")).unwrap();
        assert!(!owned_package_symlinks_broken(&nm));

        fs::remove_dir_all(&real_target).unwrap();
        assert!(
            owned_package_symlinks_broken(&nm),
            "intact self-ref symlink must not hide a dangling dependency symlink"
        );

        fs::remove_file(nm.join("ok-pkg")).unwrap();
        fs::create_dir_all(nm.join("@scope")).unwrap();
        std::os::unix::fs::symlink(root.join("missing-target"), nm.join("@scope/pkg")).unwrap();
        assert!(owned_package_symlinks_broken(&nm));
    }

    #[cfg(unix)]
    #[test]
    fn owned_package_symlinks_broken_skips_self_ref_and_workspace_links_and_checks_store_links() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store/my-app");
        let nm = root.join("node_modules");
        let local_ws = root.join("packages/lib");
        let vstore_pkg = nm.join(".lpm/foo@1.0.0+abc/node_modules/foo");
        let global_store_pkg = temp
            .path()
            .join("global-home/store/v2/links/bar/node_modules/bar");
        fs::create_dir_all(&local_ws).unwrap();
        fs::create_dir_all(&vstore_pkg).unwrap();
        fs::create_dir_all(&global_store_pkg).unwrap();

        // Corrupt `.manifest.json` proves the fast lane does not parse it.
        fs::write(nm.join(".lpm/.manifest.json"), b"{not valid json").unwrap();

        std::os::unix::fs::symlink("..", nm.join("aaa-self-rel")).unwrap();
        std::os::unix::fs::symlink(&root, nm.join("aaa-self-abs")).unwrap();
        std::os::unix::fs::symlink(&local_ws, nm.join("bbb-ws")).unwrap();
        std::os::unix::fs::symlink(".lpm/foo@1.0.0+abc/node_modules/foo", nm.join("ccc-vstore"))
            .unwrap();
        assert!(!owned_package_symlinks_broken(&nm));

        // Wiping the virtual store entry must be detected despite intact self-ref and ws links.
        fs::remove_dir_all(&vstore_pkg).unwrap();
        assert!(owned_package_symlinks_broken(&nm));

        // Global store links follow the same rule.
        fs::remove_file(nm.join("ccc-vstore")).unwrap();
        std::os::unix::fs::symlink(&global_store_pkg, nm.join("ccc-global")).unwrap();
        assert!(!owned_package_symlinks_broken(&nm));

        fs::remove_dir_all(&global_store_pkg).unwrap();
        assert!(owned_package_symlinks_broken(&nm));
    }

    #[cfg(unix)]
    #[test]
    fn owned_package_symlinks_broken_detects_later_dangling_store_link_after_intact_first_link() {
        let temp = tempfile::tempdir().unwrap();
        let nm = temp.path().join("node_modules");
        let first_target = nm.join(".lpm/aaa@1.0.0+abc/node_modules/aaa");
        let second_target = nm.join(".lpm/zzz@1.0.0+def/node_modules/zzz");
        let scoped_ok = nm.join(".lpm/@scope+a@1.0.0+111/node_modules/@scope/a");
        let scoped_bad = nm.join(".lpm/@scope+b@1.0.0+222/node_modules/@scope/b");
        fs::create_dir_all(&first_target).unwrap();
        fs::create_dir_all(&second_target).unwrap();
        fs::create_dir_all(&scoped_ok).unwrap();
        fs::create_dir_all(&scoped_bad).unwrap();
        fs::create_dir_all(nm.join("@scope")).unwrap();

        std::os::unix::fs::symlink(".lpm/aaa@1.0.0+abc/node_modules/aaa", nm.join("aaa")).unwrap();
        std::os::unix::fs::symlink(".lpm/zzz@1.0.0+def/node_modules/zzz", nm.join("zzz")).unwrap();
        std::os::unix::fs::symlink(
            "../.lpm/@scope+a@1.0.0+111/node_modules/@scope/a",
            nm.join("@scope/a"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../.lpm/@scope+b@1.0.0+222/node_modules/@scope/b",
            nm.join("@scope/b"),
        )
        .unwrap();
        assert!(!owned_package_symlinks_broken(&nm));

        // Deleting only the second top-level store entry must be caught.
        fs::remove_dir_all(&second_target).unwrap();
        assert!(
            owned_package_symlinks_broken(&nm),
            "intact first store link must not hide a dangling second store link"
        );

        // Restoring the second top-level entry and breaking a second scoped link must also be caught.
        fs::create_dir_all(&second_target).unwrap();
        assert!(!owned_package_symlinks_broken(&nm));
        fs::remove_dir_all(&scoped_bad).unwrap();
        assert!(
            owned_package_symlinks_broken(&nm),
            "intact first scoped link must not hide a dangling second scoped link"
        );
    }

    #[cfg(unix)]
    #[test]
    fn owned_package_symlinks_broken_does_not_mask_dangling_store_link_behind_relative_store_workspace_link()
     {
        let temp = tempfile::tempdir().unwrap();
        let workspace_store_pkg = temp.path().join("packages/store");
        let app_dir = temp.path().join("apps/web");
        let nm = app_dir.join("node_modules");
        let vstore_pkg = nm.join(".lpm/react@19.0.0+abc/node_modules/react");
        fs::create_dir_all(&workspace_store_pkg).unwrap();
        fs::create_dir_all(&vstore_pkg).unwrap();

        // Relative workspace link whose path contains a `store` component.
        std::os::unix::fs::symlink("../../../packages/store", nm.join("aaa-store")).unwrap();
        std::os::unix::fs::symlink(
            ".lpm/react@19.0.0+abc/node_modules/react",
            nm.join("zzz-react"),
        )
        .unwrap();
        assert!(!owned_package_symlinks_broken(&nm));

        fs::remove_dir_all(&vstore_pkg).unwrap();
        assert!(
            owned_package_symlinks_broken(&nm),
            "intact relative workspace link containing `store` must not mask a dangling .lpm link"
        );
    }

    #[test]
    fn legacy_install_hash_without_layout_epoch_invalidates_fast_and_slow_paths() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg = r#"{"name":"app","dependencies":{"a":"^1.0.0"}}"#;
        fs::write(p.join("package.json"), pkg).unwrap();
        let lock = write_test_lockfile(p);
        fs::create_dir_all(p.join("node_modules")).unwrap();

        let platform = PlatformTuple::current();
        let hash = compute_install_hash_v10(
            pkg,
            &lock,
            &[],
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &platform,
            InstallHashContext::default(),
        );
        write_install_hash(p, &hash, lpm_linker::LinkerMode::Hoisted).unwrap();
        let hash_path = p.join(".lpm/install-hash");
        let legacy: String = fs::read_to_string(&hash_path)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with("y:"))
            .map(|line| match line {
                "h:flat" => "h:fallback\n".to_string(),
                other if other.starts_with("vs:flat:") => "vs:.:none\n".to_string(),
                other => format!("{other}\n"),
            })
            .collect();
        fs::write(&hash_path, legacy).unwrap();

        let state = check_install_state_with_linker_integrity_and_dependency_engine(
            p,
            pkg,
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            "none",
            lpm_store::StoreVersion::V2,
        );
        assert!(
            !state.up_to_date,
            "legacy l:hoisted install-hash missing y:1/h:flat must invalidate"
        );
    }

    #[test]
    fn cleanup_stale_self_link_on_up_to_date_strips_manifest_and_restamps_install_hash() {
        let dir = setup_up_to_date_project_v2();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg_str = r#"{"name":"my-app","dependencies":{"a":"^1.0.0"}}"#;
        fs::write(p.join("package.json"), pkg_str).unwrap();
        let lock = write_test_lockfile(p);
        let hash = compute_install_hash(pkg_str, &lock);
        let pkg: lpm_workspace::PackageJson = serde_json::from_str(pkg_str).unwrap();

        let nm = p.join("node_modules");
        let store_pkg = nm.join(".lpm/a@1.0.0/node_modules/a");
        fs::create_dir_all(&store_pkg).unwrap();
        lpm_common::create_dir_symlink_or_junction(&store_pkg, &nm.join("a")).unwrap();
        let stale_self = nm.join("my-app");
        lpm_common::create_dir_symlink_or_junction(Path::new(".."), &stale_self).unwrap();

        let mut root_entries = std::collections::BTreeSet::new();
        root_entries.insert("a".to_string());
        root_entries.insert("my-app".to_string());
        let mut store_keys = std::collections::BTreeSet::new();
        store_keys.insert("a@1.0.0".to_string());
        lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "project-local-v2".to_string(),
            linker_mode: "linked".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries,
            store_keys,
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(p)
        .unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::Linked).unwrap();

        std::thread::sleep(std::time::Duration::from_millis(20));
        cleanup_stale_self_link_on_up_to_date(p, &pkg);

        assert!(stale_self.symlink_metadata().is_err());
        let updated_manifest = lpm_linker::v2::ProjectOwnershipManifest::read_from(p).unwrap();
        assert!(
            !updated_manifest.root_entries.contains("my-app"),
            "cleaned stale self-link must be stripped from .manifest.json root_entries"
        );
        let nm_mtime = fs::metadata(&nm).unwrap().modified().unwrap();
        let hash_mtime = fs::metadata(p.join(".lpm/install-hash"))
            .unwrap()
            .modified()
            .unwrap();
        assert!(
            hash_mtime >= nm_mtime,
            "install-hash mtime must be restamped so next run stays on O(1) fast lane"
        );
        assert!(check_install_state(p).up_to_date);
    }

    #[cfg(unix)]
    #[test]
    fn freshness_invalidates_when_virtual_store_package_entry_is_deleted_without_touching_node_modules_mtime()
     {
        let dir = setup_up_to_date_project_v2();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg_str = r#"{"name":"app","dependencies":{"express":"4.21.2"}}"#;
        fs::write(p.join("package.json"), pkg_str).unwrap();
        let lock = write_test_lockfile(p);
        let hash = compute_install_hash(pkg_str, &lock);

        let nm = p.join("node_modules");
        let express_pkg = nm.join(".lpm/express@4.21.2+aaa/node_modules/express");
        let qs_pkg = nm.join(".lpm/qs@6.13.0+bbb/node_modules/qs");
        fs::create_dir_all(&express_pkg).unwrap();
        fs::create_dir_all(&qs_pkg).unwrap();
        std::os::unix::fs::symlink(
            ".lpm/express@4.21.2+aaa/node_modules/express",
            nm.join("express"),
        )
        .unwrap();
        lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "project-local-v2".to_string(),
            linker_mode: "linked".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: ["express".to_string()].into_iter().collect(),
            store_keys: [
                "express@4.21.2+aaa".to_string(),
                "qs@6.13.0+bbb".to_string(),
            ]
            .into_iter()
            .collect(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(p)
        .unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::Linked).unwrap();
        assert!(check_install_state(p).up_to_date);

        // Delete a transitive package inside `node_modules/.lpm/` without
        // modifying `node_modules/` itself.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let nm_mtime_before = fs::metadata(&nm).unwrap().modified().unwrap();
        fs::remove_dir_all(nm.join(".lpm/qs@6.13.0+bbb")).unwrap();
        assert_eq!(
            fs::metadata(&nm).unwrap().modified().unwrap(),
            nm_mtime_before,
            "deleting a child of node_modules/.lpm leaves node_modules mtime unchanged"
        );

        assert!(
            !check_install_state(p).up_to_date,
            "deleting a virtual-store package entry must invalidate standalone freshness"
        );
        let parsed_pkg: lpm_workspace::PackageJson = serde_json::from_str(pkg_str).unwrap();
        let cfg = lpm_cli_config::GlobalConfig::empty();
        assert!(
            !check_install_state_with_parsed_manifest_and_lazy_lockfile_with_security_state(
                p,
                pkg_str,
                &parsed_pkg,
                &cfg,
                false,
                None,
                None,
                true,
                None,
            )
            .up_to_date,
            "read-only verify freshness check must also catch deleted virtual-store entries"
        );
    }

    #[cfg(unix)]
    #[test]
    fn readonly_freshness_check_catches_deleted_direct_symlink_foreign_marker_and_deleted_hoisted_entry()
     {
        // 1. Virtual-store layout: deleting a direct symlink or adding a foreign marker invalidates.
        let dir = setup_up_to_date_project_v2();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg_str = r#"{"name":"app","dependencies":{"ms":"2.1.3"}}"#;
        fs::write(p.join("package.json"), pkg_str).unwrap();
        let lock = write_test_lockfile(p);
        let hash = compute_install_hash(pkg_str, &lock);
        let parsed_pkg: lpm_workspace::PackageJson = serde_json::from_str(pkg_str).unwrap();
        let cfg = lpm_cli_config::GlobalConfig::empty();

        let nm = p.join("node_modules");
        let ms_pkg = nm.join(".lpm/ms@2.1.3+aaa/node_modules/ms");
        fs::create_dir_all(&ms_pkg).unwrap();
        std::os::unix::fs::symlink(".lpm/ms@2.1.3+aaa/node_modules/ms", nm.join("ms")).unwrap();
        lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "project-local-v2".to_string(),
            linker_mode: "linked".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: ["ms".to_string()].into_iter().collect(),
            store_keys: ["ms@2.1.3+aaa".to_string()].into_iter().collect(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(p)
        .unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::Linked).unwrap();

        let readonly_fresh = |project: &Path, text: &str, manifest: &lpm_workspace::PackageJson| {
            check_install_state_with_parsed_manifest_and_lazy_lockfile_with_security_state(
                project, text, manifest, &cfg, false, None, None, true, None,
            )
            .up_to_date
        };
        assert!(readonly_fresh(p, pkg_str, &parsed_pkg));

        fs::remove_file(nm.join("ms")).unwrap();
        assert!(
            !readonly_fresh(p, pkg_str, &parsed_pkg),
            "read-only verify freshness check must fail when a direct dependency symlink is deleted"
        );
        std::os::unix::fs::symlink(".lpm/ms@2.1.3+aaa/node_modules/ms", nm.join("ms")).unwrap();
        fs::write(nm.join(".package-lock.json"), "{}").unwrap();
        assert!(
            !readonly_fresh(p, pkg_str, &parsed_pkg),
            "read-only verify freshness check must fail when a foreign package manager marker is present"
        );

        // 2. Flat hoisted layout (`hoisted-v2.json`): deleting an owned entry invalidates.
        let hoisted_dir = TempDir::new().unwrap();
        let hp = hoisted_dir.path();
        let hoisted_pkg_str =
            r#"{"name":"hoisted-app","dependencies":{"ms":"2.1.3"},"lpm":{"linker":"hoisted"}}"#;
        fs::write(hp.join("package.json"), hoisted_pkg_str).unwrap();
        let hoisted_lock = write_test_lockfile(hp);
        let hoisted_nm = hp.join("node_modules");
        fs::create_dir_all(hoisted_nm.join("ms")).unwrap();
        lpm_linker::v2::HoistedV2Manifest {
            schema_version: lpm_linker::v2::flat_hoist::HOISTED_V2_SCHEMA_VERSION,
            generation_id: "gen-hoisted-1".to_string(),
            entries: vec![lpm_linker::v2::HoistedV2Entry {
                rel_path: "ms".to_string(),
                name: "ms".to_string(),
                version: "2.1.3".to_string(),
                source_sri: "sha512-test".to_string(),
                fingerprint: "fp-1".to_string(),
                kind: "cas".to_string(),
                link_target: None,
                detached: false,
                patch_fingerprint: None,
                instance_id: None,
            }],
            bin_shims: Some(Vec::new()),
        }
        .write_atomic(hp)
        .unwrap();
        let hoisted_hash = compute_install_hash_v10(
            hoisted_pkg_str,
            &hoisted_lock,
            &[],
            lpm_linker::LinkerMode::Hoisted,
            ObjectIntegrityPolicy::Source,
            &PlatformTuple::current(),
            InstallHashContext::default(),
        );
        write_install_hash(hp, &hoisted_hash, lpm_linker::LinkerMode::Hoisted).unwrap();
        let hoisted_pkg: lpm_workspace::PackageJson =
            serde_json::from_str(hoisted_pkg_str).unwrap();
        assert!(readonly_fresh(hp, hoisted_pkg_str, &hoisted_pkg));

        fs::remove_dir_all(hoisted_nm.join("ms")).unwrap();
        assert!(
            !readonly_fresh(hp, hoisted_pkg_str, &hoisted_pkg),
            "read-only verify freshness check must fail when a flat hoisted package directory is deleted"
        );
    }

    #[test]
    fn freshness_invalidates_when_declared_patch_file_is_edited_or_deleted() {
        let dir = setup_up_to_date_project_v2();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg_str = r#"{"name":"patched-app","dependencies":{"is-odd":"3.0.1"},"lpm":{"patchedDependencies":{"is-odd@3.0.1":{"path":"patches/is-odd@3.0.1.patch","originalIntegrity":"sha512-test"}}}}"#;
        fs::write(p.join("package.json"), pkg_str).unwrap();
        fs::create_dir_all(p.join("patches")).unwrap();
        fs::write(
            p.join("patches/is-odd@3.0.1.patch"),
            "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-old\n+ONE\n",
        )
        .unwrap();
        let lock = write_test_lockfile(p);
        let hash = compute_install_hash(pkg_str, &lock);
        write_install_hash(p, &hash, lpm_linker::LinkerMode::Linked).unwrap();

        assert!(
            check_install_state(p).up_to_date,
            "unmodified declared patch file must remain up to date"
        );

        fs::write(
            p.join("patches/is-odd@3.0.1.patch"),
            "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-old\n+TWO\n",
        )
        .unwrap();
        assert!(
            !check_install_state(p).up_to_date,
            "editing a declared patch file must invalidate up-to-date freshness"
        );

        fs::remove_dir_all(p.join("patches")).unwrap();
        assert!(
            !check_install_state(p).up_to_date,
            "deleting the patches directory must invalidate up-to-date freshness"
        );
    }

    #[test]
    fn workspace_member_freshness_invalidates_when_root_patch_file_changes() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let member = root.join("packages/app");
        fs::create_dir_all(root.join("patches")).unwrap();
        fs::create_dir_all(&member).unwrap();
        let root_pkg = r#"{"name":"root","workspaces":["packages/*"],"lpm":{"patchedDependencies":{"is-odd@3.0.1":{"path":"patches/is-odd@3.0.1.patch","originalIntegrity":"sha512-test"}}}}"#;
        let member_pkg = r#"{"name":"app","version":"1.0.0","dependencies":{"is-odd":"3.0.1"}}"#;
        fs::write(root.join("package.json"), root_pkg).unwrap();
        fs::write(member.join("package.json"), member_pkg).unwrap();
        fs::write(
            root.join("patches/is-odd@3.0.1.patch"),
            "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-old\n+ONE\n",
        )
        .unwrap();

        let fp_one = patched_dependencies_fingerprint(&member, member_pkg)
            .expect("member must include inherited workspace root patch fingerprint");
        let hash_file = format!("dummyhash\npf:{fp_one}\n");
        assert!(
            patched_dependencies_current(&hash_file, &member, member_pkg),
            "unmodified root patch file must match cached member fingerprint"
        );

        fs::write(
            root.join("patches/is-odd@3.0.1.patch"),
            "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-old\n+TWO\n",
        )
        .unwrap();
        assert!(
            !patched_dependencies_current(&hash_file, &member, member_pkg),
            "editing root patch file must invalidate member patched_dependencies_current"
        );
    }

    #[test]
    fn write_install_hash_then_edit_root_patch_invalidates_check_install_state() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let _home = scoped_home_for(root);
        let member = root.join("packages/app");
        fs::create_dir_all(root.join("patches")).unwrap();
        fs::create_dir_all(member.join("node_modules/.lpm")).unwrap();
        let root_pkg = r#"{"name":"root","workspaces":["packages/*"],"lpm":{"patchedDependencies":{"is-odd@3.0.1":{"path":"patches/is-odd@3.0.1.patch","originalIntegrity":"sha512-test"}}}}"#;
        let member_pkg = r#"{"name":"app","version":"1.0.0","dependencies":{"is-odd":"3.0.1"}}"#;
        fs::write(root.join("package.json"), root_pkg).unwrap();
        fs::write(member.join("package.json"), member_pkg).unwrap();
        fs::write(
            root.join("patches/is-odd@3.0.1.patch"),
            "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-old\n+ONE\n",
        )
        .unwrap();
        let _ = write_test_lockfile(root);
        let _ = write_test_lockfile(&member);
        let initial_hash = check_install_state(&member)
            .hash
            .expect("member must compute initial install hash");
        write_install_hash(&member, &initial_hash, lpm_linker::LinkerMode::default()).unwrap();

        assert!(
            check_install_state(&member).up_to_date,
            "freshly written install-hash with unchanged root patch must be up to date"
        );

        fs::write(
            root.join("patches/is-odd@3.0.1.patch"),
            "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-old\n+TWO\n",
        )
        .unwrap();
        assert!(
            !check_install_state(&member).up_to_date,
            "editing root patch file must invalidate check_install_state via slow path"
        );
    }

    #[test]
    fn adding_first_root_patch_invalidates_previously_unpatched_member_fast_path() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let _home = scoped_home_for(root);
        let member = root.join("packages/app");
        fs::create_dir_all(root.join("patches")).unwrap();
        fs::create_dir_all(member.join("node_modules/.lpm")).unwrap();
        let root_pkg_unpatched = r#"{"name":"root","workspaces":["packages/*"]}"#;
        let member_pkg = r#"{"name":"app","version":"1.0.0","dependencies":{"is-odd":"3.0.1"}}"#;
        fs::write(root.join("package.json"), root_pkg_unpatched).unwrap();
        fs::write(member.join("package.json"), member_pkg).unwrap();
        let _ = write_test_lockfile(root);
        let _ = write_test_lockfile(&member);

        let initial_hash = check_install_state(&member)
            .hash
            .expect("unpatched member must compute initial install hash");
        write_install_hash(&member, &initial_hash, lpm_linker::LinkerMode::default()).unwrap();
        assert!(
            check_install_state(&member).up_to_date,
            "unpatched member must be up to date on mtime fast path"
        );

        // Transition workspace root from 0 -> 1 patches without touching member package.json or lpm.lock.
        fs::write(
            root.join("patches/is-odd@3.0.1.patch"),
            "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-old\n+NEW\n",
        )
        .unwrap();
        let root_pkg_patched = r#"{"name":"root","workspaces":["packages/*"],"lpm":{"patchedDependencies":{"is-odd@3.0.1":{"path":"patches/is-odd@3.0.1.patch","originalIntegrity":"sha512-test"}}}}"#;
        fs::write(root.join("package.json"), root_pkg_patched).unwrap();

        assert!(
            !check_install_state(&member).up_to_date,
            "adding the first root patch must invalidate previously unpatched member on mtime fast path"
        );
    }

    #[test]
    fn nested_workspace_member_still_inherits_root_patches_in_active_scope() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let suite = root.join("packages/suite");
        fs::create_dir_all(root.join("patches")).unwrap();
        fs::create_dir_all(&suite).unwrap();
        let root_pkg = r#"{"name":"root","workspaces":["packages/*"],"lpm":{"patchedDependencies":{"is-odd@3.0.1":{"path":"patches/is-odd@3.0.1.patch","originalIntegrity":"sha512-test"}}}}"#;
        let suite_pkg = r#"{"name":"suite","version":"1.0.0","workspaces":["sub/*"]}"#;
        fs::write(root.join("package.json"), root_pkg).unwrap();
        fs::write(suite.join("package.json"), suite_pkg).unwrap();
        fs::write(
            root.join("patches/is-odd@3.0.1.patch"),
            "--- a/index.js\n+++ b/index.js\n",
        )
        .unwrap();

        let ws = std::sync::Arc::new(
            lpm_workspace::discover_workspace(root)
                .unwrap()
                .expect("workspace"),
        );
        let cache = std::sync::Arc::new(
            crate::workspace_discovery_cache::WorkspaceFreshnessCache::default(),
        );
        let fp = crate::workspace_discovery_cache::with_discovery(ws, cache, || {
            patched_dependencies_fingerprint(&suite, suite_pkg)
        });
        assert!(
            fp.is_some(),
            "nested workspace member declaring its own workspaces must still inherit root patches"
        );
    }

    #[test]
    fn undeclared_subdirectory_does_not_inherit_workspace_root_patches() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let undeclared = root.join("tools/extra");
        fs::create_dir_all(root.join("patches")).unwrap();
        fs::create_dir_all(&undeclared).unwrap();
        let root_pkg = r#"{"name":"root","workspaces":["packages/*"],"lpm":{"patchedDependencies":{"is-odd@3.0.1":{"path":"patches/is-odd@3.0.1.patch","originalIntegrity":"sha512-test"}}}}"#;
        let extra_pkg = r#"{"name":"extra","version":"1.0.0"}"#;
        fs::write(root.join("package.json"), root_pkg).unwrap();
        fs::write(undeclared.join("package.json"), extra_pkg).unwrap();
        fs::write(
            root.join("patches/is-odd@3.0.1.patch"),
            "--- a/index.js\n+++ b/index.js\n",
        )
        .unwrap();

        assert_eq!(
            patched_dependencies_fingerprint(&undeclared, extra_pkg),
            None,
            "undeclared subdirectory must not inherit workspace root patches"
        );
        // Even inside an active discovery scope for the workspace, an undeclared
        // subdirectory must never inherit root patches.
        let ws = std::sync::Arc::new(
            lpm_workspace::discover_workspace(root)
                .unwrap()
                .expect("workspace root"),
        );
        let cache = std::sync::Arc::new(
            crate::workspace_discovery_cache::WorkspaceFreshnessCache::default(),
        );
        let in_scope = crate::workspace_discovery_cache::with_discovery(ws, cache, || {
            patched_dependencies_fingerprint(&undeclared, extra_pkg)
        });
        assert_eq!(
            in_scope, None,
            "undeclared subdirectory must not inherit root patches inside active discovery scope"
        );
    }

    #[test]
    fn effective_patched_dependencies_match_tracks_inherited_root_patches() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        let member = root.join("packages/app");
        fs::create_dir_all(root.join("patches")).unwrap();
        fs::create_dir_all(&member).unwrap();
        let root_pkg = r#"{"name":"root","workspaces":["packages/*"],"lpm":{"patchedDependencies":{"is-odd@3.0.1":{"path":"patches/is-odd@3.0.1.patch","originalIntegrity":"sha512-test"}}}}"#;
        let member_pkg = r#"{"name":"app","version":"1.0.0"}"#;
        fs::write(root.join("package.json"), root_pkg).unwrap();
        fs::write(member.join("package.json"), member_pkg).unwrap();
        fs::write(
            root.join("patches/is-odd@3.0.1.patch"),
            "--- a/index.js\n+++ b/index.js\n-a\n+b\n",
        )
        .unwrap();

        let fp = patched_dependencies_fingerprint(&member, member_pkg)
            .expect("member must compute inherited root patch fingerprint");
        assert!(effective_patched_dependencies_match(
            &member,
            member_pkg,
            Some(&fp)
        ));
        assert!(!effective_patched_dependencies_match(
            &member, member_pkg, None
        ));

        fs::write(
            root.join("patches/is-odd@3.0.1.patch"),
            "--- a/index.js\n+++ b/index.js\n-a\n+c\n",
        )
        .unwrap();
        assert!(!effective_patched_dependencies_match(
            &member,
            member_pkg,
            Some(&fp)
        ));
    }

    #[test]
    fn bare_local_path_dependency_tracks_freshness_identically_to_file_prefix() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let local = make_dir_dep(p, "local", "1.0.0");
        let pkg = r#"{"name":"bare-app","dependencies":{"local":"./local"}}"#;
        assert!(package_json_needs_slow_freshness(pkg));
        assert!(
            !package_json_needs_slow_freshness(
                r#"{"name":"normal","main":"./index.js","dependencies":{"ms":"^2.1.3"}}"#
            ),
            "non-dependency relative paths like `main` must not disable fast freshness"
        );
        assert!(
            package_json_needs_slow_freshness(
                r#"{"name":"ws-bare","dependencies":{"local":" ./local"}}"#
            ),
            "leading whitespace before bare local path must still trigger slow freshness"
        );
        assert!(
            package_json_needs_slow_freshness(
                r#"{"name":"unicode-bare","dependencies":{"local":"\u002e/local"}}"#
            ),
            "JSON unicode-escaped bare local path must still trigger slow freshness"
        );
        assert!(
            package_json_needs_slow_freshness(
                r#"{"name":"escaped-slash","dependencies":{"local":".\/local"}}"#
            ),
            "JSON-escaped slash bare local path must still trigger slow freshness"
        );
        fs::write(p.join("package.json"), pkg).unwrap();
        let lock = write_test_lockfile(p);
        fs::create_dir_all(p.join("node_modules")).unwrap();

        let bytes = collect_file_link_manifest_bytes(p, pkg, lpm_store::StoreVersion::from_env());
        let initial_hash = compute_install_hash_v3(pkg, &lock, &bytes);
        write_install_hash(p, &initial_hash, lpm_linker::LinkerMode::default()).unwrap();
        let _home = scoped_home_for(p);
        assert!(check_install_state(p).up_to_date);

        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(
            local.join("package.json"),
            r#"{"name":"local","version":"2.0.0"}"#,
        )
        .unwrap();
        assert!(
            !check_install_state(p).up_to_date,
            "editing a bare `./local` dep's package.json must invalidate freshness"
        );
    }

    #[cfg(unix)]
    #[test]
    fn same_tick_install_hash_collision_self_heals_onto_fast_lane_after_intactness_check() {
        let dir = setup_up_to_date_project_v2();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let pkg_str = r#"{"name":"app","dependencies":{"ms":"2.1.3"}}"#;
        fs::write(p.join("package.json"), pkg_str).unwrap();
        let lock = write_test_lockfile(p);
        let hash = compute_install_hash(pkg_str, &lock);

        let nm = p.join("node_modules");
        let ms_pkg = nm.join(".lpm/ms@2.1.3+aaa/node_modules/ms");
        fs::create_dir_all(&ms_pkg).unwrap();
        std::os::unix::fs::symlink(".lpm/ms@2.1.3+aaa/node_modules/ms", nm.join("ms")).unwrap();
        lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "project-local-v2".to_string(),
            linker_mode: "linked".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: ["ms".to_string()].into_iter().collect(),
            store_keys: ["ms@2.1.3+aaa".to_string()].into_iter().collect(),
            bin_shims: Some(Vec::new()),
            packages_owner: None,
        }
        .write_atomic(p)
        .unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::Linked).unwrap();

        // Force `install-hash` mtime equal to `node_modules` mtime (simulating a
        // coarse-tick filesystem collision) and wait so wall clock advances past it.
        let nm_mtime = fs::metadata(&nm).unwrap().modified().unwrap();
        let hash_path = p.join(".lpm/install-hash");
        fs::File::options()
            .write(true)
            .open(&hash_path)
            .unwrap()
            .set_modified(nm_mtime)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));

        // First fast-path probe sees `nm_mtime == hash_mtime` and defers to full check.
        let cached_before = fs::read_to_string(&hash_path).unwrap();
        assert!(
            check_cached_state_mtime_match(
                p,
                &p.join(lpm_lockfile::LOCKFILE_NAME),
                pkg_str,
                &cached_before,
                lpm_linker::LinkerMode::Linked,
                ObjectIntegrityPolicy::Source,
                lpm_store::StoreVersion::V2,
                InstallHashContext::default(),
            )
            .is_none(),
            "same-tick collision with manifest must verify intactness before trusting fast lane"
        );

        // Full check validates intactness and self-heals `.lpm/install-hash` mtime past `nm_mtime`.
        assert!(check_install_state(p).up_to_date);
        let cached_after = fs::read_to_string(&hash_path).unwrap();
        assert!(
            check_cached_state_mtime_match(
                p,
                &p.join(lpm_lockfile::LOCKFILE_NAME),
                pkg_str,
                &cached_after,
                lpm_linker::LinkerMode::Linked,
                ObjectIntegrityPolicy::Source,
                lpm_store::StoreVersion::V2,
                InstallHashContext::default(),
            )
            .is_some(),
            "after self-healing, subsequent warm probes must hit the O(1) fast lane"
        );
    }

    #[test]
    fn tracked_virtual_store_dir_returns_none_when_explicit_shared_store_is_missing() {
        let dir = TempDir::new().unwrap();
        let member = dir.path().join("packages/app");
        fs::create_dir_all(member.join("node_modules/.lpm")).unwrap();
        let install_hash = "abc\nm:1:1:1\nvs:../../../node_modules/.lpm:store-1\n";
        assert!(
            tracked_virtual_store_dir(
                &member,
                install_hash,
                lpm_linker::LinkerMode::Linked,
                lpm_store::StoreVersion::V2,
            )
            .is_none(),
            "missing explicit shared vs: store must return None instead of falling back to local_store"
        );
    }

    #[cfg(unix)]
    #[test]
    fn truncated_manifest_and_deleted_scoped_bin_or_workspace_link_invalidate_freshness() {
        let dir = setup_up_to_date_project_v2();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let ws_lib = dir.path().join("ws-lib");
        fs::create_dir_all(&ws_lib).unwrap();
        fs::write(
            ws_lib.join("package.json"),
            r#"{"name":"@ws/lib","version":"1.0.0"}"#,
        )
        .unwrap();
        let pkg_str =
            r#"{"name":"app","dependencies":{"@scope/cli":"1.0.0","@ws/lib":"workspace:*"}}"#;
        fs::write(p.join("package.json"), pkg_str).unwrap();
        let lock = write_test_lockfile(p);
        let hash = compute_install_hash(pkg_str, &lock);

        let nm = p.join("node_modules");
        let scoped_pkg = nm.join(".lpm/@scope+cli@1.0.0+aaa/node_modules/@scope/cli");
        fs::create_dir_all(scoped_pkg.join("bin")).unwrap();
        fs::write(
            scoped_pkg.join("package.json"),
            r#"{"name":"@scope/cli","version":"1.0.0","bin":{"my-cli":"bin/cli.js"}}"#,
        )
        .unwrap();
        fs::write(scoped_pkg.join("bin/cli.js"), "#!/usr/bin/env node\n").unwrap();
        fs::create_dir_all(nm.join("@scope")).unwrap();
        std::os::unix::fs::symlink(
            "../.lpm/@scope+cli@1.0.0+aaa/node_modules/@scope/cli",
            nm.join("@scope/cli"),
        )
        .unwrap();
        fs::create_dir_all(nm.join(".bin")).unwrap();
        std::os::unix::fs::symlink("../@scope/cli/bin/cli.js", nm.join(".bin/my-cli")).unwrap();
        fs::create_dir_all(nm.join("@ws")).unwrap();
        std::os::unix::fs::symlink(&ws_lib, nm.join("@ws/lib")).unwrap();

        let manifest = lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "project-local-v2".to_string(),
            linker_mode: "linked".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: ["@scope/cli".to_string()].into_iter().collect(),
            store_keys: ["@scope+cli@1.0.0+aaa".to_string()].into_iter().collect(),
            bin_shims: Some(vec!["my-cli".to_string()]),
            packages_owner: None,
        };
        manifest.write_atomic(p).unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::Linked).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(check_install_state(p).up_to_date);

        // 1. Deleting `.bin/my-cli` without touching `node_modules/` mtime invalidates freshness.
        fs::remove_file(nm.join(".bin/my-cli")).unwrap();
        assert!(
            !check_install_state(p).up_to_date,
            "deleting node_modules/.bin/my-cli must invalidate freshness"
        );
        std::os::unix::fs::symlink("../@scope/cli/bin/cli.js", nm.join(".bin/my-cli")).unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::Linked).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(check_install_state(p).up_to_date);

        // 2. Deleting `@scope/cli` inside `@scope/` without touching `node_modules/` mtime invalidates.
        fs::remove_file(nm.join("@scope/cli")).unwrap();
        assert!(
            !check_install_state(p).up_to_date,
            "deleting node_modules/@scope/cli must invalidate freshness"
        );
        std::os::unix::fs::symlink(
            "../.lpm/@scope+cli@1.0.0+aaa/node_modules/@scope/cli",
            nm.join("@scope/cli"),
        )
        .unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::Linked).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(check_install_state(p).up_to_date);

        // 3. Deleting a declared `workspace:` link inside `@ws/` invalidates freshness.
        fs::remove_file(nm.join("@ws/lib")).unwrap();
        assert!(
            !check_install_state(p).up_to_date,
            "deleting a declared workspace: member link must invalidate freshness"
        );
        std::os::unix::fs::symlink(&ws_lib, nm.join("@ws/lib")).unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::Linked).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(check_install_state(p).up_to_date);

        // 4. Rewriting `node_modules/.lpm/.manifest.json` with identical content (e.g.
        //    whole-second mtime truncation or `cp -R`) must keep freshness intact via
        //    content digest verification, while modified content must fail immediately.
        let manifest_path = lpm_linker::v2::project_manifest_path(p);
        let original_bytes = fs::read(&manifest_path).unwrap();
        let whole_sec =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        std::fs::File::options()
            .write(true)
            .open(&manifest_path)
            .unwrap()
            .set_modified(whole_sec)
            .unwrap();
        assert!(
            check_install_state(p).up_to_date,
            "metadata-only mtime truncation on ownership manifest must stay fresh on read-only verify"
        );
        fs::write(&manifest_path, &original_bytes).unwrap();

        let mut tampered_manifest = manifest;
        tampered_manifest.bin_shims = Some(Vec::new());
        tampered_manifest.write_atomic(p).unwrap();
        assert!(
            !check_install_state(p).up_to_date,
            "modifying ownership manifest must immediately invalidate freshness without self-healing om:"
        );

        // 5. Truncating `node_modules/.lpm/.manifest.json` invalidates freshness via `om:`.
        fs::write(lpm_linker::v2::project_manifest_path(p), "").unwrap();
        assert!(
            !check_install_state(p).up_to_date,
            "truncating ownership manifest must invalidate freshness"
        );

        // 6. Malformed `om:` line fails closed unconditionally even when the ownership
        //    manifest on disk is completely intact (never silently treated as a legacy upgrade).
        fs::write(&manifest_path, &original_bytes).unwrap();
        write_install_hash(p, &hash, lpm_linker::LinkerMode::Linked).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(check_install_state(p).up_to_date);
        let hash_path = p.join(".lpm/install-hash");
        let corrupted_om = fs::read_to_string(&hash_path)
            .unwrap()
            .lines()
            .map(|line| {
                if line.starts_with("om:") {
                    "om:corrupted-stamp"
                } else {
                    line
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(&hash_path, corrupted_om).unwrap();
        assert!(
            !check_install_state(p).up_to_date,
            "malformed om: line must fail closed even when ownership manifest exists on disk"
        );
        // Also verify allow_restamp_install_hash=true does not self-heal a malformed om: line.
        let pkg_text = fs::read_to_string(p.join("package.json")).unwrap();
        let restamp_check = check_install_state_with_content_and_config(
            p,
            &pkg_text,
            &lpm_cli_config::GlobalConfig::empty(),
        );
        assert!(
            !restamp_check.up_to_date,
            "malformed om: line must never trigger legacy upgrade migration"
        );
        assert!(
            fs::read_to_string(&hash_path)
                .unwrap()
                .contains("om:corrupted-stamp"),
            "malformed om: line must not be overwritten during freshness check"
        );

        // 7. Malformed traversal paths in `sd:` fail closed.
        assert!(
            InstallSubdirStamp::parse_value("0000000000000000:../escape").is_none(),
            "parent traversal in sd: must be rejected on parse"
        );
    }

    #[cfg(unix)]
    #[test]
    fn dangling_bin_shim_helper_allows_deep_linked_pkg_and_rejects_ancestors_and_workspace_nm() {
        let ws = TempDir::new().unwrap();
        let ws_root = ws.path();
        fs::write(
            ws_root.join("package.json"),
            r#"{"name":"ws","private":true}"#,
        )
        .unwrap();

        let app_dir = ws_root.join("packages/app");
        let app_bin = app_dir.join("node_modules/.bin");
        fs::create_dir_all(&app_bin).unwrap();
        fs::write(app_dir.join("package.json"), r#"{"name":"@w/app"}"#).unwrap();

        // (a) Deeply nested build output (`dist/a/b/c/d/e/cli.js`) inside a linked sibling package
        //     where `e/` was cleaned must be accepted (beyond 4 levels, within 16 levels).
        let linked_pkg = ws_root.join("packages/linked-cli");
        fs::create_dir_all(linked_pkg.join("dist/a/b/c/d")).unwrap();
        fs::write(linked_pkg.join("package.json"), r#"{"name":"linked-cli"}"#).unwrap();
        let deep_shim = app_bin.join("deep-cli");
        std::os::unix::fs::symlink(linked_pkg.join("dist/a/b/c/d/e/cli.js"), &deep_shim).unwrap();
        assert!(
            dangling_bin_shim_points_to_local_linked_dir(&app_dir, &app_bin, &deep_shim, None),
            "deeply nested dangling build output inside linked sibling package must be allowed"
        );

        // (b) Target resolving into workspace root (ancestor of `project_dir`) must be rejected.
        let ancestor_shim = app_bin.join("ancestor-cli");
        std::os::unix::fs::symlink(ws_root.join("missing/cli.js"), &ancestor_shim).unwrap();
        assert!(
            !dangling_bin_shim_points_to_local_linked_dir(&app_dir, &app_bin, &ancestor_shim, None),
            "dangling shim resolving into workspace root ancestor must be rejected"
        );

        // (c) Target resolving into hoisted workspace `<ws>/node_modules/<pkg>` must be rejected.
        let ws_nm_pkg = ws_root.join("node_modules/hoisted-pkg");
        fs::create_dir_all(&ws_nm_pkg).unwrap();
        fs::write(ws_nm_pkg.join("package.json"), r#"{"name":"hoisted-pkg"}"#).unwrap();
        let ws_nm_shim = app_bin.join("hoisted-cli");
        std::os::unix::fs::symlink(ws_nm_pkg.join("bin/cli.js"), &ws_nm_shim).unwrap();
        assert!(
            !dangling_bin_shim_points_to_local_linked_dir(&app_dir, &app_bin, &ws_nm_shim, None),
            "dangling shim resolving into hoisted workspace node_modules must be rejected"
        );
    }

    #[test]
    fn actionable_pending_blocked_scripts_respects_deny_all_and_untrusted_auto_build() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let _home = scoped_home_for(p);
        let untrusted_pkg_str = r#"{"name":"app","dependencies":{"okpost":"1.0.0"}}"#;
        fs::write(p.join("package.json"), untrusted_pkg_str).unwrap();
        let untrusted_pkg: lpm_workspace::PackageJson =
            serde_json::from_str(untrusted_pkg_str).unwrap();

        let state = crate::build_state::BuildState {
            state_version: crate::build_state::BUILD_STATE_VERSION,
            blocked_set_fingerprint: "fp-1".to_string(),
            captured_at: "2026-01-01T00:00:00Z".to_string(),
            blocked_packages: vec![crate::build_state::BlockedPackage {
                name: "okpost".to_string(),
                version: "1.0.0".to_string(),
                integrity: Some("sha512-abc".to_string()),
                script_hash: Some("sha256-def".to_string()),
                phases_present: vec!["postinstall".to_string()],
                binding_drift: false,
                static_tier: None,
                reach: None,
                provenance_at_capture: None,
                published_at: None,
                behavioral_tags_hash: None,
                behavioral_tags: None,
            }],
            authentication_tag: None,
            drift_ignore_override: None,
            pending_trusted_packages: Vec::new(),
        };
        crate::build_state::write_build_state(p, &state).unwrap();

        let global = lpm_cli_config::GlobalConfig::empty();
        let default_cfg = crate::script_policy_config::ScriptPolicyConfig::default();

        // Deny + `--auto-build` with NO trusted entries must NOT bypass Up to date.
        assert!(
            !has_actionable_pending_blocked_scripts(
                p,
                Some(&untrusted_pkg),
                None,
                &default_cfg,
                true,
                &global,
            ),
            "deny + auto-build with zero trusted entries must not force full installs"
        );

        // `denyAll: true` must never bypass even under `--policy=allow`.
        let deny_all_cfg = crate::script_policy_config::ScriptPolicyConfig {
            deny_all: true,
            ..Default::default()
        };
        assert!(
            !has_actionable_pending_blocked_scripts(
                p,
                Some(&untrusted_pkg),
                Some(crate::script_policy_config::ScriptPolicy::Allow),
                &deny_all_cfg,
                true,
                &global,
            ),
            "denyAll must suppress lifecycle execution bypass"
        );

        // `--policy=allow` without denyAll bypasses when blocked packages exist.
        assert!(has_actionable_pending_blocked_scripts(
            p,
            Some(&untrusted_pkg),
            Some(crate::script_policy_config::ScriptPolicy::Allow),
            &default_cfg,
            false,
            &global,
        ));

        // Deny + `--auto-build` WITH a trusted entry for `okpost` DOES bypass Up to date.
        let trusted_pkg_str = r#"{"name":"app","dependencies":{"okpost":"1.0.0"},"lpm":{"trustedDependencies":["okpost"]}}"#;
        let trusted_pkg: lpm_workspace::PackageJson =
            serde_json::from_str(trusted_pkg_str).unwrap();
        assert!(
            has_actionable_pending_blocked_scripts(
                p,
                Some(&trusted_pkg),
                None,
                &default_cfg,
                true,
                &global,
            ),
            "deny + auto-build with a trusted blocked package must bypass Up to date"
        );

        // Legacy v1 BuildState (no `pending_trusted_packages` inventory) with empty
        // `blocked_packages` must trigger a one-time recapture under `--auto-build`
        // when the project declares trust entries, while staying Up to date when it has none.
        let legacy_v1_state = crate::build_state::BuildState {
            state_version: 1,
            blocked_set_fingerprint: "fp-empty".to_string(),
            captured_at: "2026-01-01T00:00:00Z".to_string(),
            blocked_packages: Vec::new(),
            authentication_tag: None,
            drift_ignore_override: None,
            pending_trusted_packages: Vec::new(),
        };
        crate::build_state::write_build_state(p, &legacy_v1_state).unwrap();
        assert!(
            !has_actionable_pending_blocked_scripts(
                p,
                Some(&untrusted_pkg),
                None,
                &default_cfg,
                true,
                &global,
            ),
            "legacy v1 build-state with no trust entries must stay Up to date under --auto-build"
        );
        assert!(
            has_actionable_pending_blocked_scripts(
                p,
                Some(&trusted_pkg),
                None,
                &default_cfg,
                true,
                &global,
            ),
            "legacy v1 build-state with trust entries must trigger one-time recapture under --auto-build"
        );
    }

    #[test]
    fn append_local_folder_copy_section_sorts_after_workspace_root_normalization() {
        let copies_a = vec![
            (
                std::path::PathBuf::from("/aaa-ws/packages/lib"),
                Some("fp-lib".to_string()),
            ),
            (
                std::path::PathBuf::from("/mmm-external/dep"),
                Some("fp-ext".to_string()),
            ),
        ];
        let copies_b = vec![
            (
                std::path::PathBuf::from("/mmm-external/dep"),
                Some("fp-ext".to_string()),
            ),
            (
                std::path::PathBuf::from("/zzz-ws/packages/lib"),
                Some("fp-lib".to_string()),
            ),
        ];
        let mut out_a = Vec::new();
        let mut out_b = Vec::new();
        append_local_folder_copy_section(&mut out_a, &copies_a, Some(Path::new("/aaa-ws")));
        append_local_folder_copy_section(&mut out_b, &copies_b, Some(Path::new("/zzz-ws")));
        assert_eq!(
            out_a, out_b,
            "local folder copy section must produce identical bytes regardless of workspace root sort order"
        );
    }

    #[test]
    fn install_hash_records_import_method_and_invalidates_when_tightened() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        let pkg = r#"{"name":"app","version":"1.0.0"}"#;
        std::fs::write(p.join("package.json"), pkg).unwrap();
        std::fs::create_dir_all(p.join("node_modules/.lpm")).unwrap();
        let manifest = lpm_linker::v2::ProjectOwnershipManifest {
            schema_version: 1,
            layout: "v2".to_string(),
            linker_mode: "linked".to_string(),
            strict_hoist: false,
            virtual_store_rel: Some(".".to_string()),
            root_entries: Default::default(),
            bin_shims: Default::default(),
            store_keys: Default::default(),
            packages_owner: None,
        };
        manifest.write_atomic(p).unwrap();

        let recorded = {
            let _env = crate::test_env::ScopedEnv::update([
                (lpm_common::ENV_PACKAGE_IMPORT_METHOD, None),
                ("NPM_CONFIG_PACKAGE_IMPORT_METHOD", None),
            ]);
            let hash = compute_install_hash_v8(
                pkg,
                "",
                b"",
                lpm_linker::LinkerMode::Linked,
                ObjectIntegrityPolicy::Source,
                &PlatformTuple::current(),
            );
            write_install_hash(p, &hash, lpm_linker::LinkerMode::Linked).unwrap();
            let recorded = std::fs::read_to_string(p.join(".lpm/install-hash")).unwrap();
            assert!(
                recorded.lines().any(|line| line == "im:auto"),
                "install-hash must record active im:<method>: {recorded}"
            );
            assert!(
                package_import_method_current(&recorded, p),
                "unchanged import method must remain current"
            );
            recorded
        };

        let _copy_env = crate::test_env::ScopedEnv::update([
            (lpm_common::ENV_PACKAGE_IMPORT_METHOD, Some("copy".into())),
            ("NPM_CONFIG_PACKAGE_IMPORT_METHOD", None),
        ]);
        assert!(
            !package_import_method_current(&recorded, p),
            "tightening import method from auto to copy must invalidate install-hash"
        );

        // Legacy install-hash without `im:` stays valid for `auto` but invalidates on `copy`.
        let legacy: String = recorded
            .lines()
            .filter(|line| !line.starts_with("im:"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !package_import_method_current(&legacy, p),
            "legacy install-hash without im: must invalidate when copy is active"
        );
    }

    #[test]
    fn manifest_for_install_hash_ignores_display_metadata_version_and_release_age_exclude() {
        let base = br#"{"name":"app","version":"1.0.0","description":"before","dependencies":{"ms":"2.1.2"}}"#;
        let bumped = br#"{"name":"app","version":"1.0.1","description":"after","keywords":["a"],"lpm":{"minimumReleaseAgeExclude":["ms"]},"dependencies":{"ms":"2.1.2"}}"#;
        assert_eq!(
            manifest_for_install_hash(base),
            manifest_for_install_hash(bumped)
        );
        // Local folder role still preserves version.
        assert_ne!(
            manifest_for_install_hash_with_role(base, ManifestHashRole::LocalFolder),
            manifest_for_install_hash_with_role(bumped, ManifestHashRole::LocalFolder)
        );
    }

    #[test]
    fn workspace_freshness_keeps_member_version_only_when_referenced_by_version_sensitive_spec() {
        let dir = TempDir::new().unwrap();
        let root_pkg = r#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#;
        fs::write(dir.path().join("package.json"), root_pkg).unwrap();
        fs::create_dir_all(dir.path().join("packages/core")).unwrap();
        fs::create_dir_all(dir.path().join("packages/web")).unwrap();
        fs::write(
            dir.path().join("packages/core/package.json"),
            r#"{"name":"@ws/core","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("packages/web/package.json"),
            r#"{"name":"@ws/web","version":"1.0.0","dependencies":{"@ws/core":"workspace:*"}}"#,
        )
        .unwrap();

        let store = lpm_store::StoreVersion::from_env();
        let before_ws_star =
            collect_file_link_manifest_bytes(&dir.path().join("packages/web"), root_pkg, store);
        fs::write(
            dir.path().join("packages/core/package.json"),
            r#"{"name":"@ws/core","version":"2.0.0"}"#,
        )
        .unwrap();
        let after_ws_star =
            collect_file_link_manifest_bytes(&dir.path().join("packages/web"), root_pkg, store);
        assert_eq!(
            before_ws_star, after_ws_star,
            "workspace:* does not depend on member version"
        );

        // Switch web to a version-sensitive range (`^1.0.0`).
        fs::write(
            dir.path().join("packages/core/package.json"),
            r#"{"name":"@ws/core","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("packages/web/package.json"),
            r#"{"name":"@ws/web","version":"1.0.0","dependencies":{"@ws/core":"^1.0.0"}}"#,
        )
        .unwrap();
        let before_range =
            collect_file_link_manifest_bytes(&dir.path().join("packages/web"), root_pkg, store);
        fs::write(
            dir.path().join("packages/core/package.json"),
            r#"{"name":"@ws/core","version":"2.0.0"}"#,
        )
        .unwrap();
        let after_range =
            collect_file_link_manifest_bytes(&dir.path().join("packages/web"), root_pkg, store);
        assert_ne!(
            before_range, after_range,
            "version-sensitive range must invalidate dependents when member version changes"
        );
    }

    #[test]
    fn members_turn_stale_when_a_root_dependency_used_by_an_override_reference_changes() {
        let dir = TempDir::new().unwrap();
        let store = lpm_store::StoreVersion::from_env();
        fs::create_dir_all(dir.path().join("packages/app")).unwrap();
        let app_pkg = r#"{"name":"@ws/app","version":"1.0.0"}"#;
        fs::write(dir.path().join("packages/app/package.json"), app_pkg).unwrap();

        // Without a `$` override reference, changing root deps does not change member snapshot.
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"],"dependencies":{"ms":"2.1.2"}}"#,
        )
        .unwrap();
        let before_plain =
            collect_file_link_manifest_bytes(&dir.path().join("packages/app"), app_pkg, store);
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"],"dependencies":{"ms":"2.1.3"}}"#,
        )
        .unwrap();
        let after_plain =
            collect_file_link_manifest_bytes(&dir.path().join("packages/app"), app_pkg, store);
        assert_eq!(
            before_plain, after_plain,
            "root dependency edit without $ override reference must not invalidate members"
        );

        // With a `$` override reference, changing root deps MUST invalidate members.
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"],"dependencies":{"ms":"2.1.2"},"overrides":{"ms":"$ms"}}"#,
        )
        .unwrap();
        let before_ref =
            collect_file_link_manifest_bytes(&dir.path().join("packages/app"), app_pkg, store);
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"],"dependencies":{"ms":"2.1.3"},"overrides":{"ms":"$ms"}}"#,
        )
        .unwrap();
        let after_ref =
            collect_file_link_manifest_bytes(&dir.path().join("packages/app"), app_pkg, store);
        assert_ne!(
            before_ref, after_ref,
            "root dependency edit referenced by $ override must invalidate members"
        );
    }

    #[test]
    fn upstream_member_runtime_dep_edit_invalidates_dependent_but_not_unrelated_sibling() {
        let dir = TempDir::new().unwrap();
        let store = lpm_store::StoreVersion::from_env();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("packages/core")).unwrap();
        fs::create_dir_all(dir.path().join("packages/web")).unwrap();
        fs::create_dir_all(dir.path().join("packages/other")).unwrap();
        let web_pkg =
            r#"{"name":"@ws/web","version":"1.0.0","dependencies":{"@ws/core":"workspace:*"}}"#;
        let other_pkg = r#"{"name":"@ws/other","version":"1.0.0"}"#;
        fs::write(
            dir.path().join("packages/core/package.json"),
            r#"{"name":"@ws/core","version":"1.0.0","dependencies":{"ms":"2.1.2"}}"#,
        )
        .unwrap();
        fs::write(dir.path().join("packages/web/package.json"), web_pkg).unwrap();
        fs::write(dir.path().join("packages/other/package.json"), other_pkg).unwrap();

        let web_before =
            collect_file_link_manifest_bytes(&dir.path().join("packages/web"), web_pkg, store);
        let other_before =
            collect_file_link_manifest_bytes(&dir.path().join("packages/other"), other_pkg, store);

        fs::write(
            dir.path().join("packages/core/package.json"),
            r#"{"name":"@ws/core","version":"1.0.0","dependencies":{"ms":"2.1.2","lodash":"^4.17.21"}}"#,
        )
        .unwrap();

        let web_after =
            collect_file_link_manifest_bytes(&dir.path().join("packages/web"), web_pkg, store);
        let other_after =
            collect_file_link_manifest_bytes(&dir.path().join("packages/other"), other_pkg, store);

        assert_ne!(
            web_before, web_after,
            "adding a runtime dep to an upstream workspace member must invalidate dependents"
        );
        assert_eq!(
            other_before, other_after,
            "editing a member's deps must not invalidate unrelated siblings"
        );
    }

    #[test]
    fn aliased_workspace_catalog_and_named_root_version_bumps_invalidate_dependents() {
        let dir = TempDir::new().unwrap();
        let store = lpm_store::StoreVersion::from_env();
        fs::create_dir_all(dir.path().join("packages/utils")).unwrap();
        fs::create_dir_all(dir.path().join("packages/catlib")).unwrap();
        fs::create_dir_all(dir.path().join("packages/app")).unwrap();

        let root_v1 = r#"{"name":"@ws/root-pkg","version":"1.0.0","workspaces":["packages/*"],"catalog":{"@ws/catlib":"^1.0.0"}}"#;
        let root_v2 = r#"{"name":"@ws/root-pkg","version":"2.0.0","workspaces":["packages/*"],"catalog":{"@ws/catlib":"^1.0.0"}}"#;
        let app_pkg = r#"{"name":"@ws/app","version":"1.0.0","dependencies":{"my-utils":"workspace:@ws/utils@^1.0.0","@ws/catlib":"catalog:","@ws/root-pkg":"^1.0.0"}}"#;
        fs::write(dir.path().join("package.json"), root_v1).unwrap();
        fs::write(
            dir.path().join("packages/utils/package.json"),
            r#"{"name":"@ws/utils","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("packages/catlib/package.json"),
            r#"{"name":"@ws/catlib","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(dir.path().join("packages/app/package.json"), app_pkg).unwrap();

        let baseline =
            collect_file_link_manifest_bytes(&dir.path().join("packages/app"), app_pkg, store);

        // Aliased workspace range bump:
        fs::write(
            dir.path().join("packages/utils/package.json"),
            r#"{"name":"@ws/utils","version":"2.0.0"}"#,
        )
        .unwrap();
        let after_alias =
            collect_file_link_manifest_bytes(&dir.path().join("packages/app"), app_pkg, store);
        assert_ne!(
            baseline, after_alias,
            "aliased workspace range must track version"
        );

        // Catalog-targeted member bump:
        fs::write(
            dir.path().join("packages/catlib/package.json"),
            r#"{"name":"@ws/catlib","version":"2.0.0"}"#,
        )
        .unwrap();
        let after_catalog =
            collect_file_link_manifest_bytes(&dir.path().join("packages/app"), app_pkg, store);
        assert_ne!(
            after_alias, after_catalog,
            "catalog range to member must track version"
        );

        // Named workspace root bump:
        fs::write(dir.path().join("package.json"), root_v2).unwrap();
        let after_root =
            collect_file_link_manifest_bytes(&dir.path().join("packages/app"), app_pkg, store);
        assert_ne!(
            after_catalog, after_root,
            "version-sensitive ref to named root must track version"
        );
    }

    #[test]
    fn root_peer_provider_edit_invalidates_member_with_peer_dependency() {
        let dir = TempDir::new().unwrap();
        let store = lpm_store::StoreVersion::from_env();
        fs::create_dir_all(dir.path().join("packages/ui")).unwrap();
        fs::create_dir_all(dir.path().join("packages/plain")).unwrap();
        let ui_pkg =
            r#"{"name":"@ws/ui","version":"1.0.0","peerDependencies":{"react":"^18.0.0"}}"#;
        let plain_pkg = r#"{"name":"@ws/plain","version":"1.0.0"}"#;
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"],"dependencies":{"react":"18.2.0"}}"#,
        )
        .unwrap();
        fs::write(dir.path().join("packages/ui/package.json"), ui_pkg).unwrap();
        fs::write(dir.path().join("packages/plain/package.json"), plain_pkg).unwrap();

        let ui_before =
            collect_file_link_manifest_bytes(&dir.path().join("packages/ui"), ui_pkg, store);
        let plain_before =
            collect_file_link_manifest_bytes(&dir.path().join("packages/plain"), plain_pkg, store);

        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"],"dependencies":{"react":"19.0.0"}}"#,
        )
        .unwrap();

        let ui_after =
            collect_file_link_manifest_bytes(&dir.path().join("packages/ui"), ui_pkg, store);
        let plain_after =
            collect_file_link_manifest_bytes(&dir.path().join("packages/plain"), plain_pkg, store);

        assert_ne!(
            ui_before, ui_after,
            "root dependency edit must invalidate member that can consume root peer providers"
        );
        assert_eq!(
            plain_before, plain_after,
            "root dependency edit must not invalidate member with no peer or override link"
        );
    }

    #[test]
    fn upstream_graph_includes_named_root_peer_deps_and_filters_incompatible_sibling_ranges() {
        let dir = TempDir::new().unwrap();
        let store = lpm_store::StoreVersion::from_env();
        fs::create_dir_all(dir.path().join("packages/core")).unwrap();
        fs::create_dir_all(dir.path().join("packages/from-root")).unwrap();
        fs::create_dir_all(dir.path().join("packages/peer-consumer")).unwrap();
        fs::create_dir_all(dir.path().join("packages/npm-v2-consumer")).unwrap();

        let root_v1 = r#"{"name":"@ws/rootpkg","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"root-dep":"^1.0.0"}}"#;
        let core_v1 = r#"{"name":"core","version":"1.0.0","dependencies":{"core-dep":"^1.0.0"}}"#;
        let from_root_pkg = r#"{"name":"@ws/from-root","version":"1.0.0","dependencies":{"@ws/rootpkg":"workspace:*"}}"#;
        let peer_consumer_pkg = r#"{"name":"@ws/peer-consumer","version":"1.0.0","peerDependencies":{"core":"workspace:*"}}"#;
        let npm_v2_consumer_pkg =
            r#"{"name":"@ws/npm-v2","version":"1.0.0","dependencies":{"core":"^2.0.0"}}"#;

        fs::write(dir.path().join("package.json"), root_v1).unwrap();
        fs::write(dir.path().join("packages/core/package.json"), core_v1).unwrap();
        fs::write(
            dir.path().join("packages/from-root/package.json"),
            from_root_pkg,
        )
        .unwrap();
        fs::write(
            dir.path().join("packages/peer-consumer/package.json"),
            peer_consumer_pkg,
        )
        .unwrap();
        fs::write(
            dir.path().join("packages/npm-v2-consumer/package.json"),
            npm_v2_consumer_pkg,
        )
        .unwrap();

        let ws = std::sync::Arc::new(
            lpm_workspace::discover_workspace(dir.path())
                .unwrap()
                .expect("workspace"),
        );
        let peer_upstream =
            upstream_workspace_member_dirs(&ws, &dir.path().join("packages/peer-consumer"));
        assert!(
            peer_upstream
                .iter()
                .any(|p| lpm_workspace::is_same_directory(p, &dir.path().join("packages/core"))),
            "peerDependencies workspace:* must include @ws/core as upstream: {peer_upstream:?}"
        );
        let npm_v2_upstream =
            upstream_workspace_member_dirs(&ws, &dir.path().join("packages/npm-v2-consumer"));
        assert!(
            npm_v2_upstream.is_empty(),
            "incompatible range core@^2.0.0 against local core@1.0.0 must NOT include sibling as upstream: {npm_v2_upstream:?}"
        );

        let from_root_before = collect_file_link_manifest_bytes(
            &dir.path().join("packages/from-root"),
            from_root_pkg,
            store,
        );
        let peer_before = collect_file_link_manifest_bytes(
            &dir.path().join("packages/peer-consumer"),
            peer_consumer_pkg,
            store,
        );
        let npm_v2_before = collect_file_link_manifest_bytes(
            &dir.path().join("packages/npm-v2-consumer"),
            npm_v2_consumer_pkg,
            store,
        );

        // Edit named workspace root's runtime deps -> from-root must invalidate.
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"@ws/rootpkg","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"root-dep":"^1.0.0","extra-root":"^1.0.0"}}"#,
        )
        .unwrap();
        let from_root_after = collect_file_link_manifest_bytes(
            &dir.path().join("packages/from-root"),
            from_root_pkg,
            store,
        );
        assert_ne!(
            from_root_before, from_root_after,
            "member depending on named workspace root via workspace:* must track root runtime dep edits"
        );

        // Edit core@1.0.0's runtime deps -> peer-consumer must invalidate, npm-v2-consumer must NOT.
        fs::write(
            dir.path().join("packages/core/package.json"),
            r#"{"name":"core","version":"1.0.0","dependencies":{"core-dep":"^1.0.0","added":"^1.0.0"}}"#,
        )
        .unwrap();
        let peer_after = collect_file_link_manifest_bytes(
            &dir.path().join("packages/peer-consumer"),
            peer_consumer_pkg,
            store,
        );
        let npm_v2_after = collect_file_link_manifest_bytes(
            &dir.path().join("packages/npm-v2-consumer"),
            npm_v2_consumer_pkg,
            store,
        );
        assert_ne!(
            peer_before, peer_after,
            "member declaring peerDependencies workspace:* on core must track core runtime dep edits"
        );
        assert_eq!(
            npm_v2_before, npm_v2_after,
            "member depending on incompatible core@^2.0.0 must NOT be invalidated by local core@1.0.0 edits"
        );

        // Unversioned sibling (`*` with missing version) and prerelease sibling
        // (`*` / `latest` with `1.0.0-beta.1` / `0.0.0-development`) must match
        // using the installer's exact `workspace_version` + `version_satisfies` rules.
        fs::create_dir_all(dir.path().join("packages/unversioned")).unwrap();
        fs::create_dir_all(dir.path().join("packages/beta-lib")).unwrap();
        fs::create_dir_all(dir.path().join("packages/dev-lib")).unwrap();
        fs::create_dir_all(dir.path().join("packages/wildcard-consumer")).unwrap();
        fs::write(
            dir.path().join("packages/unversioned/package.json"),
            r#"{"name":"@ws/unversioned","dependencies":{"u-dep":"^1.0.0"}}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("packages/beta-lib/package.json"),
            r#"{"name":"@ws/beta-lib","version":"1.0.0-beta.1","dependencies":{"b-dep":"^1.0.0"}}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("packages/dev-lib/package.json"),
            r#"{"name":"@ws/dev-lib","version":"0.0.0-development","dependencies":{"d-dep":"^1.0.0"}}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("packages/wildcard-consumer/package.json"),
            r#"{"name":"@ws/wildcard-consumer","version":"1.0.0","dependencies":{"@ws/unversioned":"*","@ws/beta-lib":"*","@ws/dev-lib":"latest"}}"#,
        )
        .unwrap();
        let ws2 = std::sync::Arc::new(
            lpm_workspace::discover_workspace(dir.path())
                .unwrap()
                .expect("workspace"),
        );
        let wildcard_upstream =
            upstream_workspace_member_dirs(&ws2, &dir.path().join("packages/wildcard-consumer"));
        for expected in [
            "packages/unversioned",
            "packages/beta-lib",
            "packages/dev-lib",
        ] {
            assert!(
                wildcard_upstream
                    .iter()
                    .any(|p| lpm_workspace::is_same_directory(p, &dir.path().join(expected))),
                "wildcard/latest spec must recognize {expected} as upstream: {wildcard_upstream:?}"
            );
        }
    }

    #[test]
    fn workspace_freshness_streams_identically_and_canonicalizes_members_once() {
        let dir = TempDir::new().unwrap();
        let store = lpm_store::StoreVersion::from_env();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-perf","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("packages/shared")).unwrap();
        fs::write(
            dir.path().join("packages/shared/package.json"),
            r#"{"name":"@ws/shared","version":"1.0.0","dependencies":{"leaf":"^1.0.0"}}"#,
        )
        .unwrap();

        let member_count = 20usize;
        let mut member_dirs = Vec::with_capacity(member_count);
        for i in 0..member_count {
            let mdir = dir.path().join(format!("packages/m{i:02}"));
            fs::create_dir_all(&mdir).unwrap();
            let pkg = format!(
                r#"{{"name":"@ws/m{i:02}","version":"1.0.0","dependencies":{{"@ws/shared":"workspace:*"}}}}"#
            );
            fs::write(mdir.join("package.json"), &pkg).unwrap();
            member_dirs.push((mdir, pkg));
        }

        let ws = std::sync::Arc::new(
            lpm_workspace::discover_workspace(dir.path())
                .unwrap()
                .expect("workspace"),
        );
        let cache = std::sync::Arc::new(
            crate::workspace_discovery_cache::WorkspaceFreshnessCache::default(),
        );
        crate::workspace_discovery_cache::with_discovery(
            std::sync::Arc::clone(&ws),
            std::sync::Arc::clone(&cache),
            || {
                for (mdir, pkg) in &member_dirs {
                    let input = collect_file_link_manifest_input(
                        mdir,
                        pkg,
                        store,
                        LockRootPeerHint::Known(false),
                    );
                    let mut streamed = Sha256::new();
                    input.feed_to_hasher(&mut streamed);
                    let materialized = input.into_bytes();
                    let mut direct = Sha256::new();
                    direct.update(materialized.as_ref());
                    assert_eq!(
                        streamed.finalize(),
                        direct.finalize(),
                        "streamed overlay hash must match materialized bytes bit-for-bit"
                    );
                }
            },
        );
        // 1 root + 1 root package.json + 21 members = 23 distinct paths; with
        // memoized WorkspaceFreshnessGraph and canonicalize_cached, total
        // syscalls stay O(N), well below O(N^2) = 441.
        let calls = cache.canonicalize_call_count();
        assert!(
            calls <= member_count * 2 + 10,
            "workspace freshness must canonicalize each path O(1) times across all importers, got {calls} calls for {member_count} members"
        );
    }

    #[test]
    fn verify_deps_freshness_accepts_one_run_linker_override_until_config_changes() {
        let dir = tempfile::tempdir().unwrap();
        let _home = scoped_home_for(dir.path());
        let pkg_json = r#"{"name":"demo","version":"1.0.0","dependencies":{"is-odd":"3.0.1"}}"#;
        std::fs::write(dir.path().join("package.json"), pkg_json).unwrap();
        std::fs::write(dir.path().join("lpm.lock"), "").unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules")).unwrap();
        let pkg: lpm_workspace::PackageJson = serde_json::from_str(pkg_json).unwrap();
        let global = lpm_cli_config::GlobalConfig::empty();

        let store_version = lpm_store::StoreVersion::from_env();
        let object_integrity_policy =
            lpm_cli_config::resolve_object_integrity_policy(&global).unwrap();
        let security_analysis_policy =
            if crate::source_analysis_config::read_install_time_source_analysis(&global).unwrap() {
                SecurityAnalysisPolicy::Enabled
            } else {
                SecurityAnalysisPolicy::Disabled
            };
        let engine_key = crate::commands::install::dev_dependency_engine_key_with_workspace_hint(
            dir.path(),
            None,
            false,
        )
        .unwrap();
        let file_link_input = collect_file_link_manifest_input(
            dir.path(),
            pkg_json,
            store_version,
            LockRootPeerHint::FromContent(""),
        );
        let hash = compute_install_hash_v10_streamed_with_manifests(
            pkg_json,
            |_| {},
            |hasher| file_link_input.feed_to_hasher(hasher),
            lpm_linker::LinkerMode::Hoisted,
            object_integrity_policy,
            &PlatformTuple::current(),
            InstallHashContext {
                dependency_engine_key: &engine_key,
                security_analysis_policy,
            },
        );
        crate::linker_config::sync_scope_linker_override(
            Some(lpm_linker::LinkerMode::Hoisted),
            || {
                write_install_hash_with_known_runtime_state(
                    dir.path(),
                    &hash,
                    lpm_linker::LinkerMode::Hoisted,
                    object_integrity_policy,
                    &PlatformTuple::current(),
                    &engine_key,
                    KnownInstallHashRuntimeState {
                        lockfile_path: &dir.path().join("lpm.lock"),
                        node_runtime_fingerprint: None,
                        security_analysis_policy,
                        sync_noop_proof: None,
                        release_age_policy_key: None,
                        security_verification_key: None,
                        libc_answers_key: None,
                    },
                )
            },
        )
        .unwrap();

        let verify_state =
            check_install_state_with_parsed_manifest_and_lazy_lockfile_with_security_state(
                dir.path(),
                pkg_json,
                &pkg,
                &global,
                false,
                None,
                None,
                false,
                None,
            );
        assert!(
            verify_state.up_to_date,
            "freshness check after `lpm install --linker hoisted` must not warn out of date"
        );

        let install_state =
            check_install_state_with_content_and_config(dir.path(), pkg_json, &global);
        assert!(
            !install_state.up_to_date,
            "plain `lpm install` without --linker must still reconcile back to the configured layout"
        );

        let updated_pkg_json = r#"{"name":"demo","version":"1.0.0","dependencies":{"is-odd":"3.0.1"},"lpm":{"linker":"isolated"}}"#;
        std::fs::write(dir.path().join("package.json"), updated_pkg_json).unwrap();
        let updated_pkg: lpm_workspace::PackageJson =
            serde_json::from_str(updated_pkg_json).unwrap();
        let after_config_change =
            check_install_state_with_parsed_manifest_and_lazy_lockfile_with_security_state(
                dir.path(),
                updated_pkg_json,
                &updated_pkg,
                &global,
                false,
                None,
                None,
                false,
                None,
            );
        assert!(
            !after_config_change.up_to_date,
            "changing package.json > lpm.linker must invalidate a prior one-run --linker override"
        );
    }
}
