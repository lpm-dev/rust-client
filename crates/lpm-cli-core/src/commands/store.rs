mod lockfile_verification;
mod maintenance;

use crate::install_ui;
use lpm_common::color::Painted;
use lpm_common::{
    LpmError, LpmRoot, format_bytes, sanitize_for_terminal, with_exclusive_lock, with_shared_lock,
    with_shared_lock_readonly_fallback,
};
use lpm_store::PackageStore;
use lpm_store::v2::LinkEntryFiles;
use std::collections::HashSet;

#[derive(Debug, clap::Subcommand)]
pub(crate) enum StoreCmd {
    /// Verify the integrity and metadata of all store versions.
    Verify {
        /// Parse package.json files and validate package identity and integrity.
        #[arg(long)]
        deep: bool,

        /// Refresh missing or stale package security caches.
        #[arg(long)]
        fix: bool,
    },

    /// Print the root directory of the shared package store.
    Path,

    /// Remove all data from every package store version.
    Clean,
}

/// Manage the global content-addressable package store.
///
/// Actions: verify, path, clean.
///
/// Locking model:
/// - `verify` traverses the store and acquires the **shared** half of
///   the store lock so it can't race a concurrent `clean` mid-walk.
/// - `clean` is destructive and acquires the **exclusive** half — it
///   waits for in-flight readers (installs, patch, rebuild,
///   approve-scripts, audit, store verify, cache prune) to release
///   before touching the CAS.
/// - `path` just prints the configured store root (no I/O); no lock needed.
///
/// Reachability-aware orphan cleanup lives in `lpm cache prune` —
/// `lpm store` covers integrity, listing the path, and the blunt wipe.
pub async fn run(action: StoreCmd, json_output: bool) -> Result<(), LpmError> {
    let store = PackageStore::default_location()?;
    let root = LpmRoot::from_env()?;

    match action {
        StoreCmd::Verify { deep, fix } => {
            maintenance::ensure_directory(&root.store_root())?;
            if fix {
                with_shared_lock(root.store_lock(), || {
                    run_verify(&root, &store, deep, true, json_output)
                })
            } else {
                with_shared_lock_readonly_fallback(root.store_lock(), || {
                    run_verify(&root, &store, deep, false, json_output)
                })
            }
        }
        StoreCmd::Path => {
            let path = store.root().display().to_string();
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({"success": true, "path": path})
                    )
                    .unwrap()
                );
            } else {
                println!("{}", lpm_common::sanitize_terminal_inline(&path));
            }
            Ok(())
        }
        StoreCmd::Clean => {
            maintenance::ensure_directory(&root.store_root())?;
            with_exclusive_lock(root.store_lock(), || run_clean(&root, json_output))
        }
    }
}

const CLEAN_RETIRE_PREFIX: &str = ".tmp.clean.";

fn should_fallback_clean_rename_to_direct_remove(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::StorageFull
            | std::io::ErrorKind::QuotaExceeded
            | std::io::ErrorKind::ResourceBusy
    ) {
        return true;
    }
    #[cfg(windows)]
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(libc::ENOSPC | libc::EDQUOT | libc::EBUSY)
    ) {
        return true;
    }
    false
}

/// Atomically retire `path` to a sibling `.tmp.clean.<pid>.<nonce>` path inside
/// `store_root` so an interrupted `lpm store clean` never leaves half-deleted
/// objects at live store paths. Returns `Ok(Some(retired_path))` when retired,
/// `Ok(None)` when `path` was absent or already removed (e.g. symlink or
/// direct-removal fallback on `ENOSPC`/`EDQUOT`/`EBUSY`/`PermissionDenied`),
/// along with any bytes freed directly.
fn retire_store_generation_for_clean(
    store_root: &std::path::Path,
    path: &std::path::Path,
) -> Result<(Option<std::path::PathBuf>, u64), LpmError> {
    use rand::Rng as _;

    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((None, 0)),
        Err(error) => return Err(error.into()),
    };
    if lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir() {
        let freed = lpm_common::remove_path_entry_counting_freed_bytes(path)?;
        return Ok((None, freed));
    }
    for _ in 0..8 {
        let nonce: u64 = rand::rng().next_u64();
        let retired = store_root.join(format!(
            "{CLEAN_RETIRE_PREFIX}{}.{nonce:016x}",
            std::process::id()
        ));
        match std::fs::rename(path, &retired) {
            Ok(()) => return Ok((Some(retired), 0)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((None, 0)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) if should_fallback_clean_rename_to_direct_remove(&error) => {
                // On a full filesystem (ENOSPC/EDQUOT) or when an OS handle
                // blocks directory rename (EBUSY/Windows PermissionDenied),
                // fall back to direct removal under the exclusive store lock
                // so cleanup can still reclaim space.
                let freed = lpm_common::remove_path_entry_counting_freed_bytes(path)?;
                return Ok((None, freed));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(LpmError::Store(format!(
        "failed to allocate temporary retirement path while cleaning {}",
        path.display()
    )))
}

/// Sweep any leftover `.tmp.clean.*` directories in `store_root` from an
/// earlier interrupted `lpm store clean`. Safe to run whenever the caller
/// holds the exclusive store lock.
fn sweep_leftover_clean_retirements(
    store_root: &std::path::Path,
) -> Result<(usize, u64), LpmError> {
    let entries = match std::fs::read_dir(store_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => return Err(error.into()),
    };
    let mut swept = 0usize;
    let mut freed_bytes = 0u64;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(CLEAN_RETIRE_PREFIX) {
            continue;
        }
        let path = entry.path();
        match lpm_common::remove_path_entry_counting_freed_bytes(&path) {
            Ok(bytes) => {
                swept = swept.saturating_add(1);
                freed_bytes = freed_bytes.saturating_add(bytes);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok((swept, freed_bytes))
}

/// Blunt store wipe — removes the v1, v2, and v3 store directories in their
/// entirety.
///
/// This preserves the old whole-store wipe behavior as an explicit,
/// scoped, named command for the rare "nuke
/// everything" workflow. For everyday maintenance use
/// `lpm cache prune --apply`, which is reference-aware and won't evict packages
/// currently referenced by a project lockfile.
///
/// The human and JSON output cover all supported store versions so "Wiped
/// package store" remains truthful across default and rollback layouts.
///
/// The version subdirectories are the unit of removal so the
/// outer `store/` dir (`.gc.lock`, other control files) stays intact.
fn run_clean(root: &LpmRoot, json_output: bool) -> Result<(), LpmError> {
    let store_root = root.store_root();
    let v1 = root.store_v1();
    let v2 = store_root.join("v2");
    let v3 = store_root.join("v3");
    let owners = store_root.join("owners");

    // Sweep any leftover `.tmp.clean.*` directories from an earlier interrupted
    // clean before checking whether anything exists to clean.
    let (leftover_swept, leftover_bytes) = sweep_leftover_clean_retirements(&store_root)?;

    let v1_existed = maintenance::entry_exists(&v1)?;
    let v2_existed = maintenance::entry_exists(&v2)?;
    let v3_existed = maintenance::entry_exists(&v3)?;
    let owners_existed = maintenance::entry_exists(&owners)?;

    if !v1_existed && !v2_existed && !v3_existed && !owners_existed && leftover_swept == 0 {
        if json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&clean_json_payload(&v1, &v2, &v3, 0, 0, 0)).unwrap()
            );
        } else {
            install_ui::done("Store is already empty");
        }
        return Ok(());
    }

    // Atomically retire every live generation directory to a sibling
    // `.tmp.clean.<pid>.<nonce>` path BEFORE recursively deleting any bytes,
    // so an interrupted clean (Ctrl-C / SIGKILL) never leaves half-deleted
    // objects visible under `v2/objects/`.
    let (v1_retired, v1_direct_bytes) = if v1_existed {
        retire_store_generation_for_clean(&store_root, &v1)?
    } else {
        (None, 0)
    };
    let (v2_retired, v2_direct_bytes) = if v2_existed {
        retire_store_generation_for_clean(&store_root, &v2)?
    } else {
        (None, 0)
    };
    let (v3_retired, v3_direct_bytes) = if v3_existed {
        retire_store_generation_for_clean(&store_root, &v3)?
    } else {
        (None, 0)
    };
    let (owners_retired, _) = if owners_existed {
        retire_store_generation_for_clean(&store_root, &owners)?
    } else {
        (None, 0)
    };

    // Now recursively remove the retired directories, counting freed bytes once
    // per hard-linked file.
    let delete_retired = |retired: Option<std::path::PathBuf>| -> Result<u64, LpmError> {
        match retired {
            Some(path) => Ok(lpm_common::remove_path_entry_counting_freed_bytes(&path)?),
            None => Ok(0),
        }
    };
    let v1_bytes = v1_direct_bytes.saturating_add(delete_retired(v1_retired)?);
    let v2_bytes = v2_direct_bytes
        .saturating_add(delete_retired(v2_retired)?)
        .saturating_add(leftover_bytes);
    let v3_bytes = v3_direct_bytes.saturating_add(delete_retired(v3_retired)?);
    let _ = delete_retired(owners_retired)?;

    let bytes_before = v1_bytes + v2_bytes + v3_bytes;
    let affected_global_tools = if !json_output && (v2_existed || v3_existed) {
        let global_root = root.global_root();
        lpm_global::read_for(root).ok().map_or(0, |manifest| {
            manifest
                .packages
                .values()
                .filter(|entry| {
                    entry.source != lpm_global::PackageSource::LocalLink
                        && lpm_global::validated_install_root_relative(&global_root, &entry.root)
                            .ok()
                            .is_none_or(|install_root| {
                                !matches!(
                                    lpm_global::validate_install_root(
                                        &install_root,
                                        Some(&entry.commands),
                                    ),
                                    Ok(lpm_global::InstallRootStatus::Ready { .. })
                                )
                            })
                })
                .count()
        })
    } else {
        0
    };

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&clean_json_payload(
                &v1, &v2, &v3, v1_bytes, v2_bytes, v3_bytes,
            ))
            .unwrap()
        );
    } else {
        install_ui::done_untrusted(&format!(
            "Wiped package store · freed {}",
            format_bytes(bytes_before)
        ));
        eprintln!(
            "  {}",
            install_ui::dim(
                "Projects with a local virtual store remain usable. Run `lpm install` in those that use the global virtual store, and `lpm global update` for global tools that do."
            )
        );
        if affected_global_tools > 0 {
            let noun = if affected_global_tools == 1 {
                "global tool"
            } else {
                "global tools"
            };
            crate::output::warn_line(install_ui::terminal_line!(
                "{} installed {} may have links pointing into the cleared store — run `lpm global update` to repair them.",
                affected_global_tools,
                noun
            ));
        }
    }

    Ok(())
}

fn clean_json_payload(
    v1: &std::path::Path,
    v2: &std::path::Path,
    v3: &std::path::Path,
    v1_removed_bytes: u64,
    v2_removed_bytes: u64,
    v3_removed_bytes: u64,
) -> serde_json::Value {
    let removed_bytes = v1_removed_bytes + v2_removed_bytes + v3_removed_bytes;
    serde_json::json!({
        "success": true,
        "removed_bytes": removed_bytes,
        "removed": format_bytes(removed_bytes),
        // Legacy alias retained for clients that previously read the
        // v1-only clean response. `v1_path` / `v2_path` are the
        // authoritative fields post-v2.
        "path": v1.display().to_string(),
        "v1_path": v1.display().to_string(),
        "v2_path": v2.display().to_string(),
        "v3_path": v3.display().to_string(),
        "v1_removed_bytes": v1_removed_bytes,
        "v2_removed_bytes": v2_removed_bytes,
        "v3_removed_bytes": v3_removed_bytes,
    })
}

/// One walked store entry — v1 or v2 — handed to the unified verify
/// loop. `inline_integrity` is `Some` on v2 (read from the link
/// sidecar's `source_sri`) and `None` on v1 (the loop falls back to
/// `read_stored_integrity` against `<dir>/.integrity`).
struct StoreVerifyEntry {
    name: String,
    version: String,
    dir: std::path::PathBuf,
    inline_integrity: Option<String>,
    object_path: Option<String>,
    store_version: Option<lpm_store::StoreVersion>,
    tree_digest: Option<String>,
    /// See [`lpm_store::v2::LinkMeta::unshared`].
    unshared: bool,
    /// Owning `<project>/node_modules/.lpm` root when this entry lives in a
    /// project-local virtual store rather than under `~/.lpm/store`.
    local_virtual_store_root: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Copy)]
struct StoreVerifyCounts {
    links: usize,
    objects: usize,
    sources: usize,
    trees: usize,
    blobs: usize,
    materialized: usize,
}

impl StoreVerifyCounts {
    fn is_empty(self) -> bool {
        self.links == 0
            && self.objects == 0
            && self.sources == 0
            && self.trees == 0
            && self.blobs == 0
            && self.materialized == 0
    }
}

const MAX_STAGE_ONE_VERIFY_THREADS: usize = 8;
const MAX_DEEP_SECURITY_VERIFY_THREADS: usize = 4;
const MAX_COMPARE_FILES_THREADS: usize = 4;

fn stage_one_verify_threads(job_count: usize) -> usize {
    lpm_common::resources::effective_cpu_count()
        .min(MAX_STAGE_ONE_VERIFY_THREADS)
        .min(job_count.max(1))
}

fn deep_security_verify_threads(job_count: usize) -> usize {
    let mem_cap = if lpm_common::resources::effective_memory_limit_bytes()
        .is_some_and(|bytes| bytes <= 768 * 1024 * 1024)
    {
        2
    } else {
        MAX_DEEP_SECURITY_VERIFY_THREADS
    };
    lpm_common::resources::effective_cpu_count()
        .min(mem_cap)
        .min(job_count.max(1))
}

/// Comparing files runs beside the analysis, which has the other threads.
fn compare_files_threads(job_count: usize) -> usize {
    lpm_common::resources::effective_cpu_count()
        .min(MAX_COMPARE_FILES_THREADS)
        .min(job_count.max(1))
}

/// Execute store verification work on a dedicated, thread-bounded Rayon pool
/// so deep AST security analysis cannot fan out across all host cores, spike
/// RSS, or trigger allocator/VFS contention on high-core machines.
fn run_bounded_verify_pool<I: Send, T: Send>(
    num_threads: usize,
    name_prefix: &'static str,
    input: I,
    parallel: impl FnOnce(I) -> T + Send,
    fallback: impl FnOnce(I) -> T,
) -> T {
    if num_threads <= 1 {
        return fallback(input);
    }
    match rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .thread_name(move |index| format!("{name_prefix}-{index}"))
        .build()
    {
        Ok(pool) => pool.install(|| parallel(input)),
        Err(_) => fallback(input),
    }
}

/// Minimal package.json projection for `lpm store verify --deep`.
///
/// Validates that the root is a syntactically valid JSON object while skipping
/// all fields other than `name` and `version` without building a `serde_json::Value` DOM.
/// `Some(Some(s))` means the field was present with string value `s`;
/// `Some(None)` means the field was present with a non-string JSON value.
#[derive(Debug, PartialEq, Eq)]
struct PackageIdentityManifest {
    name: Option<Option<String>>,
    version: Option<Option<String>>,
}

enum FieldValue {
    String(String),
    NonString,
}

impl<'de> serde::Deserialize<'de> for FieldValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct FieldValueVisitor;

        impl<'de> serde::de::Visitor<'de> for FieldValueVisitor {
            type Value = FieldValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FieldValue::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(FieldValue::String(v))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FieldValue::NonString)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(FieldValue::NonString)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(FieldValue::NonString)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FieldValue::NonString)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(FieldValue::NonString)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(FieldValue::NonString)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(FieldValue::NonString)
            }
        }

        deserializer.deserialize_any(FieldValueVisitor)
    }
}

enum PackageIdentityParseResult {
    Object(PackageIdentityManifest),
    NonObject,
}

impl<'de> serde::Deserialize<'de> for PackageIdentityParseResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RootVisitor;

        impl<'de> serde::de::Visitor<'de> for RootVisitor {
            type Value = PackageIdentityParseResult;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON value")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut name = None;
                let mut version = None;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "name" => {
                            name = Some(match map.next_value::<FieldValue>()? {
                                FieldValue::String(s) => Some(s),
                                FieldValue::NonString => None,
                            });
                        }
                        "version" => {
                            version = Some(match map.next_value::<FieldValue>()? {
                                FieldValue::String(s) => Some(s),
                                FieldValue::NonString => None,
                            });
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(PackageIdentityParseResult::Object(
                    PackageIdentityManifest { name, version },
                ))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(PackageIdentityParseResult::NonObject)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(PackageIdentityParseResult::NonObject)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(PackageIdentityParseResult::NonObject)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(PackageIdentityParseResult::NonObject)
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(PackageIdentityParseResult::NonObject)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(PackageIdentityParseResult::NonObject)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(PackageIdentityParseResult::NonObject)
            }
        }

        deserializer.deserialize_any(RootVisitor)
    }
}

/// Verify presence and lockfile-marker consistency of every store
/// entry.
///
/// Basic mode: each package directory must exist and contain a
/// non-empty `package.json`. Catches missing-directory, empty-
/// directory, and missing-manifest corruption.
///
/// Deep mode (`--deep`): additionally parses `package.json` to assert
/// the declared `name`/`version` match the store-entry coordinates,
/// and compares the stored integrity marker (`v1` `.integrity` file or
/// virtual-store link sidecar's `source_sri`) against the current project
/// lockfile's claimed integrity for that package. Detects marker
/// drift and lockfile poisoning that would change the claimed source
/// hash.
///
/// Deep mode also re-hashes every v3 CAS blob and validates its content-plus-
/// mode key, compares the files v2 link entries were given with their store
/// objects, and verifies v2 store objects (re-hashing tree content digests
/// when recorded, or comparing metadata baselines under Source policy). v1
/// directories retain marker-consistency verification.
///
/// Fix mode (`--fix`): auto-repair stale `.lpm-security.json`
/// behavioral caches. Without `--fix`, verify is read-only.
///
/// Walks v1 package directories plus v2 and v3 virtual-store entries.
fn run_verify(
    lpm_root: &LpmRoot,
    store: &PackageStore,
    deep: bool,
    fix: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let deep = deep || fix;
    maintenance::verify_roots(&lpm_root.store_root())?;
    let mut packages: Vec<StoreVerifyEntry> = list_v1_verify_entries(store)?;
    let v2_listing = list_v2_verify_entries(lpm_root)?;
    let v3_listing = list_virtual_verify_entries(lpm_root, lpm_store::StoreVersion::V3)?;
    let local_listing = list_project_local_verify_entries(lpm_root);
    let virtual_link_count = v2_listing.links() + v3_listing.links() + local_listing.links();
    let mut sidecar_issues = v2_listing.issues;
    sidecar_issues.extend(v3_listing.issues);
    sidecar_issues.extend(local_listing.issues);
    packages.extend(v2_listing.packages);
    packages.extend(v3_listing.packages);
    packages.extend(local_listing.packages);
    let mut virtual_object_paths =
        list_virtual_object_paths(lpm_root, lpm_store::StoreVersion::V2)?;
    virtual_object_paths.extend(list_virtual_object_paths(
        lpm_root,
        lpm_store::StoreVersion::V3,
    )?);
    let v2_store =
        lpm_store::v2::Store::from_lpm_root_for_version(lpm_root, lpm_store::StoreVersion::V2);
    let v3_store =
        lpm_store::v2::Store::from_lpm_root_for_version(lpm_root, lpm_store::StoreVersion::V3);
    let cas_verification = v3_store.verify_file_cas(deep)?.unwrap_or_default();
    sidecar_issues.extend(
        cas_verification
            .issues
            .iter()
            .map(|issue| format!("v3 CAS — {}", sanitize_for_terminal(issue))),
    );
    let v2_object_entries = v2_store.iter_all_object_entries_for_verify()?;
    let v2_adopted_segments = v2_store.all_adopted_object_record_segments_for_verify()?;
    let has_v2_object_targets = !v2_object_entries.is_empty() || !v2_adopted_segments.is_empty();
    let verify_counts = StoreVerifyCounts {
        links: virtual_link_count,
        objects: virtual_object_paths
            .len()
            .max(v2_object_entries.len() + v2_adopted_segments.len()),
        sources: cas_verification.sources,
        trees: cas_verification.trees,
        blobs: cas_verification.blobs,
        materialized: cas_verification.materialized,
    };

    if !json_output {
        install_ui::phase("Verifying store integrity");
        print_verify_counts(verify_counts);
    }

    let store_root = lpm_root.store_root();
    let mut lockfile_verification = lockfile_verification::load(deep, &store_root, &packages);
    let mut corrupted = std::mem::take(&mut lockfile_verification.issues);
    corrupted.append(&mut sidecar_issues);
    if packages.is_empty()
        && corrupted.is_empty()
        && verify_counts.is_empty()
        && !has_v2_object_targets
    {
        if json_output {
            let mut result = build_verify_envelope(true, deep, 0, 0, 0, &[], 0, 0);
            if deep {
                result["linked_packages_compared"] = serde_json::json!(0);
            }
            attach_cas_verification(&mut result, &cas_verification, deep);
            lockfile_verification.attach(&mut result, deep);
            println!("{}", serde_json::to_string_pretty(&result).unwrap());
        } else {
            lockfile_verification.print_scope();
            install_ui::done("Store is empty — nothing to verify");
        }
        return Ok(());
    }

    let mut verified = 0u32;
    let mut cache_evicted_entries = 0u32;
    let mut compared_links = 0u32;
    let mut v2_objects_checked = 0usize;
    let mut v2_objects_content_rehashed = 0usize;
    let mut v2_objects_metadata_only = 0usize;
    let mut security_mismatches = 0u32;
    let mut security_reanalyzed = 0u32;
    let mut security_fix_failures = 0u32;
    let mut referenced_objects_ok = true;
    let v2_paths = lpm_store::v2::StoreV2Paths::from_lpm_root(lpm_root);
    let v3_paths = lpm_store::v2::StoreV2Paths::from_lpm_root_v3(lpm_root);

    struct EntryStageOneOutcome {
        entry_index: usize,
        safe_name: String,
        safe_version: String,
        referenced_object_failed: bool,
        cache_evicted: bool,
        compared_lockfile: bool,
        corrupted: Vec<String>,
        passed: bool,
        security_cache_object_dir: Option<std::path::PathBuf>,
        security_cache_source_sri: Option<String>,
    }

    let check_entry = |(entry_index, entry): (usize, &StoreVerifyEntry)| -> EntryStageOneOutcome {
        let StoreVerifyEntry {
            name,
            version,
            dir,
            inline_integrity,
            object_path,
            store_version,
            tree_digest,
            unshared: _,
            local_virtual_store_root,
        } = entry;
        let safe_name = sanitize_for_terminal(name);
        let safe_version = sanitize_for_terminal(version);
        let mut outcome = EntryStageOneOutcome {
            entry_index,
            safe_name,
            safe_version,
            referenced_object_failed: false,
            cache_evicted: false,
            compared_lockfile: false,
            corrupted: Vec::new(),
            passed: false,
            security_cache_object_dir: None,
            security_cache_source_sri: None,
        };

        if let Some(object_path) = object_path {
            let safe_object_path = sanitize_for_terminal(object_path);
            let Some(source_sri) = inline_integrity.as_deref() else {
                outcome.referenced_object_failed = true;
                outcome.corrupted.push(format!(
                    "{}@{} — virtual-store link missing source integrity for {safe_object_path}",
                    outcome.safe_name, outcome.safe_version
                ));
                return outcome;
            };
            let paths = if *store_version == Some(lpm_store::StoreVersion::V3) {
                &v3_paths
            } else {
                &v2_paths
            };
            let expected_object_path = match paths.relative_object_path(source_sri) {
                Ok(path) => path,
                Err(e) => {
                    outcome.referenced_object_failed = true;
                    outcome.corrupted.push(format!(
                        "{}@{} — invalid referenced object hash: {}",
                        outcome.safe_name,
                        outcome.safe_version,
                        sanitize_for_terminal(&e.to_string())
                    ));
                    return outcome;
                }
            };
            if *object_path != expected_object_path {
                outcome.referenced_object_failed = true;
                outcome.corrupted.push(format!(
                    "{}@{} — object path mismatch: sidecar '{}' != hash '{}'",
                    outcome.safe_name,
                    outcome.safe_version,
                    safe_object_path,
                    sanitize_for_terminal(&expected_object_path)
                ));
                return outcome;
            }
            if !virtual_object_paths.contains(&(
                store_version.unwrap_or(lpm_store::StoreVersion::V2),
                object_path.clone(),
            )) {
                if local_virtual_store_root.is_some() {
                    // Project-local and global-install `.lpm/` trees are
                    // self-contained; if the shared global store cache was
                    // cleaned (`lpm store clean`), still validate the local
                    // package directory/manifest and report the entry as
                    // unverified due to global cache eviction (not corrupted).
                    outcome.cache_evicted = true;
                } else {
                    outcome.referenced_object_failed = true;
                    outcome.corrupted.push(format!(
                        "{}@{} — referenced object missing: {safe_object_path}",
                        outcome.safe_name, outcome.safe_version
                    ));
                    return outcome;
                }
            }
            if !outcome.cache_evicted {
                let expected_tree_digest = if *store_version == Some(lpm_store::StoreVersion::V3) {
                    match v3_store.file_cas_tree_digest(source_sri) {
                        Ok(digest) => digest,
                        Err(error) => {
                            outcome.corrupted.push(format!(
                                "{}@{} — invalid CAS source record: {}",
                                outcome.safe_name,
                                outcome.safe_version,
                                sanitize_for_terminal(&error.to_string())
                            ));
                            return outcome;
                        }
                    }
                } else {
                    None
                };
                if tree_digest.as_deref() != expected_tree_digest.as_deref() {
                    outcome.corrupted.push(format!(
                        "{}@{} — CAS tree reference mismatch",
                        outcome.safe_name, outcome.safe_version
                    ));
                    return outcome;
                }
                outcome.security_cache_object_dir = paths.resolved_object_dir(source_sri).ok();
                outcome.security_cache_source_sri = Some(source_sri.to_owned());
            }
        }

        let verify_root = local_virtual_store_root.as_deref().unwrap_or(&store_root);
        if let Err(error) = maintenance::verify_directory_chain(verify_root, dir) {
            outcome.corrupted.push(format!(
                "{}@{} — {error}",
                outcome.safe_name, outcome.safe_version
            ));
            return outcome;
        }
        let pkg_json_path = dir.join("package.json");
        match std::fs::symlink_metadata(&pkg_json_path) {
            Ok(metadata)
                if metadata.is_file()
                    && !lpm_common::is_symlink_or_junction(&metadata)
                    && metadata.len() > 0 => {}
            Ok(_) => {
                outcome.corrupted.push(format!(
                    "{}@{} — package.json must be a nonempty regular file",
                    outcome.safe_name, outcome.safe_version
                ));
                return outcome;
            }
            Err(error) => {
                outcome.corrupted.push(format!(
                    "{}@{} — missing or unreadable package.json: {}",
                    outcome.safe_name,
                    outcome.safe_version,
                    sanitize_for_terminal(&error.to_string())
                ));
                return outcome;
            }
        }

        if deep {
            match lpm_common::read_text_file_capped_nofollow(
                &pkg_json_path,
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            ) {
                Ok(content) => match serde_json::from_str::<PackageIdentityParseResult>(&content) {
                    Ok(PackageIdentityParseResult::NonObject) => {
                        outcome.corrupted.push(format!(
                            "{}@{} — package.json must contain an object",
                            outcome.safe_name, outcome.safe_version
                        ));
                        return outcome;
                    }
                    Ok(PackageIdentityParseResult::Object(pkg)) => {
                        let mut invalid_identity = false;
                        for (field, actual, expected) in [
                            ("name", pkg.name.as_ref(), name),
                            ("version", pkg.version.as_ref(), version),
                        ] {
                            if let Some(value) = actual
                                && value.as_deref() != Some(expected.as_str())
                            {
                                outcome.corrupted.push(format!(
                                    "{}@{} — package.json {field} mismatch: expected '{}'",
                                    outcome.safe_name,
                                    outcome.safe_version,
                                    sanitize_for_terminal(expected)
                                ));
                                invalid_identity = true;
                            }
                        }
                        if invalid_identity {
                            return outcome;
                        }
                    }
                    Err(e) => {
                        outcome.corrupted.push(format!(
                            "{}@{} — invalid package.json: {}",
                            outcome.safe_name,
                            outcome.safe_version,
                            sanitize_for_terminal(&e.to_string())
                        ));
                        return outcome;
                    }
                },
                Err(e) => {
                    outcome.corrupted.push(format!(
                        "{}@{} — unreadable package.json: {}",
                        outcome.safe_name,
                        outcome.safe_version,
                        sanitize_for_terminal(&e.to_string())
                    ));
                    return outcome;
                }
            }

            if let Some(expected_integrity) = lockfile_verification.expected.get(&entry_index) {
                let stored = match inline_integrity.as_deref() {
                    Some(integrity) => Ok(Some(std::borrow::Cow::Borrowed(integrity))),
                    None => match lpm_common::read_text_file_capped_nofollow(
                        &dir.join(".integrity"),
                        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                    ) {
                        Ok(integrity) => {
                            Ok(Some(std::borrow::Cow::Owned(integrity.trim().to_owned())))
                        }
                        Err(lpm_common::BoundedReadError::NotFound { .. }) => Ok(None),
                        Err(error) => Err(error),
                    },
                };
                match stored {
                    Ok(Some(stored)) => {
                        let matches = stored == *expected_integrity;
                        if !matches {
                            outcome.corrupted.push(format!(
                                "{}@{} — integrity mismatch: stored '{}...' != lockfile '{}...'",
                                outcome.safe_name,
                                outcome.safe_version,
                                truncate_chars_safe(&sanitize_for_terminal(&stored), 20),
                                truncate_chars_safe(&sanitize_for_terminal(expected_integrity), 20),
                            ));
                        }
                        outcome.compared_lockfile = true;
                        if !matches {
                            return outcome;
                        }
                    }
                    Ok(None) => {
                        tracing::debug!(
                            "{name}@{version}: no integrity record (pre-integrity store)"
                        );
                    }
                    Err(error) => {
                        outcome.corrupted.push(format!(
                            "{}@{} — unreadable integrity marker: {}",
                            outcome.safe_name,
                            outcome.safe_version,
                            sanitize_for_terminal(&error.to_string()),
                        ));
                        return outcome;
                    }
                }
            }
        }

        outcome.passed = true;
        outcome
    };

    let stage_one_outcomes: Vec<EntryStageOneOutcome> = if packages.len() >= 4 {
        run_bounded_verify_pool(
            stage_one_verify_threads(packages.len()),
            "lpm-store-verify-meta",
            packages.as_slice(),
            |slice| {
                use rayon::prelude::*;
                slice.par_iter().enumerate().map(check_entry).collect()
            },
            |slice| slice.iter().enumerate().map(check_entry).collect(),
        )
    } else {
        packages.iter().enumerate().map(check_entry).collect()
    };

    // Verify all v2 store objects BEFORE running any `--fix` security analysis
    // or writing `.lpm-security.json` so tampered or corrupted store objects
    // are never analyzed and cached under their original tarball `source_sri`.
    let mut corrupted_v2_object_paths: HashSet<String> = HashSet::new();
    {
        enum V2ObjectVerifyTarget {
            Dir(std::path::PathBuf, String),
            Adopted(String),
        }
        let mut object_targets: Vec<V2ObjectVerifyTarget> = v2_object_entries
            .into_iter()
            .map(|(dir, segment)| V2ObjectVerifyTarget::Dir(dir, segment))
            .collect();
        // Always verify adopted objects: link comparison only checks
        // metadata and cannot catch same-size/same-mtime tampering or a
        // redirected link sidecar.
        object_targets.extend(
            v2_adopted_segments
                .into_iter()
                .map(V2ObjectVerifyTarget::Adopted),
        );
        if deep {
            let verify_one = |target: &V2ObjectVerifyTarget| {
                let object_rel = match target {
                    V2ObjectVerifyTarget::Dir(_, segment)
                    | V2ObjectVerifyTarget::Adopted(segment) => format!("objects/{segment}"),
                };
                let result = match target {
                    V2ObjectVerifyTarget::Dir(dir, segment) => {
                        v2_store.verify_object_dir_deep(dir, segment)
                    }
                    V2ObjectVerifyTarget::Adopted(segment) => {
                        v2_store.verify_adopted_object_deep(segment)
                    }
                };
                (object_rel, result)
            };
            let outcomes: Vec<(
                String,
                Result<lpm_store::v2::V2ObjectVerifyOutcome, LpmError>,
            )> = if object_targets.len() >= 2 {
                run_bounded_verify_pool(
                    compare_files_threads(object_targets.len()),
                    "lpm-store-verify-v2-objects",
                    object_targets.as_slice(),
                    |targets| {
                        use rayon::prelude::*;
                        targets.par_iter().map(verify_one).collect()
                    },
                    |targets| targets.iter().map(verify_one).collect(),
                )
            } else {
                object_targets.iter().map(verify_one).collect()
            };
            for (object_rel, outcome) in outcomes {
                v2_objects_checked += 1;
                match outcome {
                    Ok(checked) => {
                        if checked.content_rehashed {
                            v2_objects_content_rehashed += 1;
                        } else if checked.metadata_compared {
                            v2_objects_metadata_only += 1;
                        }
                        if let Some(issue) = checked.issue {
                            referenced_objects_ok = false;
                            corrupted_v2_object_paths.insert(object_rel);
                            corrupted.push(sanitize_for_terminal(&issue));
                        }
                    }
                    Err(error) => {
                        referenced_objects_ok = false;
                        corrupted_v2_object_paths.insert(object_rel);
                        corrupted.push(format!(
                            "v2 object verification failed: {}",
                            sanitize_for_terminal(&error.to_string())
                        ));
                    }
                }
            }
        } else {
            let verify_one_fast = |target: &V2ObjectVerifyTarget| {
                let object_rel = match target {
                    V2ObjectVerifyTarget::Dir(_, segment)
                    | V2ObjectVerifyTarget::Adopted(segment) => format!("objects/{segment}"),
                };
                let result = match target {
                    V2ObjectVerifyTarget::Dir(dir, segment) => {
                        v2_store.verify_object_dir_fast(dir, segment)
                    }
                    V2ObjectVerifyTarget::Adopted(segment) => {
                        v2_store.verify_adopted_object_fast(segment)
                    }
                };
                (object_rel, result)
            };
            let outcomes: Vec<(String, Result<Option<String>, LpmError>)> =
                if object_targets.len() >= 4 {
                    run_bounded_verify_pool(
                        stage_one_verify_threads(object_targets.len()),
                        "lpm-store-verify-v2-objects-fast",
                        object_targets.as_slice(),
                        |targets| {
                            use rayon::prelude::*;
                            targets.par_iter().map(verify_one_fast).collect()
                        },
                        |targets| targets.iter().map(verify_one_fast).collect(),
                    )
                } else {
                    object_targets.iter().map(verify_one_fast).collect()
                };
            for (object_rel, outcome) in outcomes {
                v2_objects_checked += 1;
                match outcome {
                    Ok(Some(issue)) => {
                        referenced_objects_ok = false;
                        corrupted_v2_object_paths.insert(object_rel);
                        corrupted.push(sanitize_for_terminal(&issue));
                    }
                    Ok(None) => {}
                    Err(error) => {
                        referenced_objects_ok = false;
                        corrupted_v2_object_paths.insert(object_rel);
                        corrupted.push(format!(
                            "v2 object verification failed: {}",
                            sanitize_for_terminal(&error.to_string())
                        ));
                    }
                }
            }
        }
    }

    // What became of each link's files, `None` where that isn't checked.
    // Cache-evicted entries have no global backing store object to verify
    // against; never trust a co-located project-local snapshot as a substitute.
    let compare_files = |outcome: &EntryStageOneOutcome| {
        let entry = &packages[outcome.entry_index];
        let is_checked = deep
            && outcome.passed
            && !outcome.cache_evicted
            && !entry.unshared
            && entry.store_version == Some(lpm_store::StoreVersion::V2);
        let source_sri = entry.inline_integrity.as_deref().filter(|_| is_checked)?;
        let link_dir = entry
            .dir
            .ancestors()
            .nth(entry.name.split('/').count() + 1)?;
        v2_store
            .link_entry_files(link_dir, &entry.name, source_sri)
            .transpose()
    };
    let mut linked_files: Vec<Option<Result<LinkEntryFiles, LpmError>>> = if deep {
        run_bounded_verify_pool(
            compare_files_threads(stage_one_outcomes.len()),
            "lpm-store-verify-files",
            stage_one_outcomes.as_slice(),
            |outcomes| {
                use rayon::prelude::*;
                outcomes.par_iter().map(compare_files).collect::<Vec<_>>()
            },
            |outcomes| outcomes.iter().map(compare_files).collect(),
        )
    } else {
        Vec::new()
    };
    linked_files.resize_with(stage_one_outcomes.len(), || None);

    let mut security_checked_objects = HashSet::new();
    struct SecurityVerifyJob {
        entry_index: usize,
        safe_name: String,
        safe_version: String,
        security_cache_dir: std::path::PathBuf,
        source_integrity: Option<String>,
        allow_fix_write: bool,
    }
    enum SecurityVerifyOutcome {
        DirectoryChanged(String),
        Checked {
            /// `None` when the cache matches a fresh analysis.
            cache: Option<(SecurityCacheState, Option<Result<(), String>>)>,
            /// A virtual-store link whose own files analyse differently from
            /// the object its cache describes.
            link_differs: bool,
        },
    }
    #[derive(Clone, Copy)]
    enum SecurityCacheState {
        Missing,
        /// Present but unreadable, of an older schema, or not recorded for
        /// this package's tarball (written by an earlier release, or shipped
        /// in the package).
        Outdated,
        Differs,
        /// No integrity to bind a cache to (a v1 entry without a usable
        /// `.integrity`), so `--fix` can't write one; a reinstall can.
        NoIntegrity,
    }

    let cas_has_issues = !cas_verification.issues.is_empty();
    let mut security_jobs = Vec::new();
    for (outcome, link_files_res) in stage_one_outcomes.iter().zip(&linked_files) {
        if !outcome.passed || !deep || outcome.cache_evicted {
            continue;
        }
        let entry = &packages[outcome.entry_index];
        // Never analyze or refresh `.lpm-security.json` for a v2 store object
        // that failed deep integrity verification, or for v3 CAS objects when
        // CAS verification reported any issues.
        if entry.store_version == Some(lpm_store::StoreVersion::V2)
            && entry
                .object_path
                .as_deref()
                .is_some_and(|path| corrupted_v2_object_paths.contains(path))
        {
            continue;
        }
        if entry.store_version == Some(lpm_store::StoreVersion::V3) && cas_has_issues {
            continue;
        }
        let files_changed_or_unreadable = matches!(
            link_files_res,
            Some(Ok(LinkEntryFiles::Changed)) | Some(Err(_))
        );
        // Virtual-store links strip `.lpm-security.json`; installs read the
        // analysis from the shared object directory, so verify checks it there.
        let security_cache_dir = outcome
            .security_cache_object_dir
            .as_deref()
            .unwrap_or(&entry.dir);
        if outcome.security_cache_object_dir.is_some()
            && entry.local_virtual_store_root.is_none()
            && !security_checked_objects.insert(security_cache_dir.to_path_buf())
        {
            continue;
        }
        security_jobs.push(SecurityVerifyJob {
            entry_index: outcome.entry_index,
            safe_name: outcome.safe_name.clone(),
            safe_version: outcome.safe_version.clone(),
            security_cache_dir: security_cache_dir.to_path_buf(),
            // A v1 entry's `.integrity` is the store's, written over anything
            // the package shipped.
            source_integrity: outcome
                .security_cache_source_sri
                .clone()
                .or_else(|| lpm_store::read_recorded_source_integrity(&entry.dir)),
            allow_fix_write: fix && !files_changed_or_unreadable,
        });
    }

    let mut security_outcomes_by_entry: std::collections::HashMap<usize, SecurityVerifyOutcome> =
        std::collections::HashMap::with_capacity(security_jobs.len());
    if deep && !security_jobs.is_empty() {
        let v2_links_root = v2_paths.links_root();
        let v3_links_root = v3_paths.links_root();
        let run_security_job = |job: SecurityVerifyJob| -> (usize, SecurityVerifyOutcome) {
            // The cache describes the directory that holds it (the shared
            // object for a virtual-store link), so that directory is the one
            // analyzed and repaired.
            let cache_dir = match maintenance::open_verified_directory_chain(
                &store_root,
                &job.security_cache_dir,
            ) {
                Ok(dir) => dir,
                Err(error) => {
                    return (
                        job.entry_index,
                        SecurityVerifyOutcome::DirectoryChanged(format!(
                            "{}@{} — {error}",
                            job.safe_name, job.safe_version
                        )),
                    );
                }
            };

            let cached = job
                .source_integrity
                .as_deref()
                .and_then(|source_integrity| {
                    lpm_security::behavioral::read_cached_analysis_from_open_dir(
                        &cache_dir,
                        source_integrity,
                    )
                });
            let fresh = lpm_security::behavioral::analyze_package_from_open_dir(
                &cache_dir,
                lpm_security::behavioral::PackageDirectory::Published,
            );
            // A link's own files are only compared, never written into the
            // object's cache: a link edited to look clean must not make its
            // object look clean.
            let entry = &packages[job.entry_index];
            let link_path = &entry.dir;
            let link_differs = if entry.unshared || job.security_cache_dir == *link_path {
                false
            } else {
                let link_verify_root = entry
                    .local_virtual_store_root
                    .as_deref()
                    .unwrap_or(&store_root);
                match maintenance::open_verified_directory_chain(link_verify_root, link_path) {
                    Ok(link_dir) => !security_analysis_matches(
                        &fresh,
                        &lpm_security::behavioral::analyze_package_from_open_dir(
                            &link_dir,
                            lpm_security::behavioral::PackageDirectory::Published,
                        ),
                    ),
                    Err(error) => {
                        return (
                            job.entry_index,
                            SecurityVerifyOutcome::DirectoryChanged(format!(
                                "{}@{} — {error}",
                                job.safe_name, job.safe_version
                            )),
                        );
                    }
                }
            };

            let is_adopted_link_dir = job.security_cache_dir.starts_with(&v2_links_root)
                || job.security_cache_dir.starts_with(&v3_links_root);
            // Compare and (when --fix is active and object + link passed deep
            // integrity verification) repair through the pinned directory
            // handle immediately so both analyses drop before the worker returns.
            let cache = match cached {
                Some(ref cached_analysis) if security_analysis_matches(cached_analysis, &fresh) => {
                    None
                }
                cached_opt => {
                    let cache = if job.source_integrity.is_none() {
                        SecurityCacheState::NoIntegrity
                    } else if cached_opt.is_some() {
                        SecurityCacheState::Differs
                    } else {
                        match cache_dir.symlink_metadata(".lpm-security.json") {
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                SecurityCacheState::Missing
                            }
                            _ => SecurityCacheState::Outdated,
                        }
                    };
                    let fix_result = match job.source_integrity.as_deref() {
                        Some(source_integrity)
                            if job.allow_fix_write && !is_adopted_link_dir && !link_differs =>
                        {
                            let write_res = write_security_cache_for_verify_in_dir(
                                &cache_dir,
                                &fresh,
                                source_integrity,
                                &job.safe_name,
                                &job.safe_version,
                            );
                            if write_res.is_ok()
                                && entry.store_version == Some(lpm_store::StoreVersion::V2)
                            {
                                v2_store.refresh_object_dir_mtime_after_security_write(
                                    &job.security_cache_dir,
                                    source_integrity,
                                );
                            }
                            Some(write_res)
                        }
                        _ => None,
                    };
                    Some((cache, fix_result))
                }
            };
            (
                job.entry_index,
                SecurityVerifyOutcome::Checked {
                    cache,
                    link_differs,
                },
            )
        };

        let analyzed: Vec<_> = if security_jobs.len() >= 2 {
            let threads = deep_security_verify_threads(security_jobs.len());
            run_bounded_verify_pool(
                threads,
                "lpm-store-verify-deep",
                security_jobs,
                |jobs| {
                    use rayon::prelude::*;
                    jobs.into_par_iter().map(run_security_job).collect()
                },
                |jobs| jobs.into_iter().map(run_security_job).collect(),
            )
        } else {
            security_jobs.into_iter().map(run_security_job).collect()
        };
        security_outcomes_by_entry.extend(analyzed);
    }

    for (mut outcome, linked_files) in stage_one_outcomes.into_iter().zip(linked_files) {
        if outcome.referenced_object_failed {
            referenced_objects_ok = false;
        }
        if outcome.compared_lockfile {
            lockfile_verification.record_comparison(outcome.entry_index);
        }
        corrupted.append(&mut outcome.corrupted);
        if !outcome.passed {
            continue;
        }
        if outcome.cache_evicted {
            cache_evicted_entries += 1;
            continue;
        }
        let linked_files = match linked_files.transpose() {
            Ok(files) => files,
            Err(error) => {
                corrupted.push(format!(
                    "{}@{} — unreadable files: {}",
                    outcome.safe_name,
                    outcome.safe_version,
                    sanitize_for_terminal(&error.to_string())
                ));
                continue;
            }
        };
        compared_links += u32::from(linked_files.is_some());
        let files_changed = linked_files == Some(LinkEntryFiles::Changed);
        if files_changed {
            corrupted.push(format!(
                "{}@{} — installed files differ from the store object (run `lpm install --force` in a project that uses it)",
                outcome.safe_name, outcome.safe_version
            ));
        }
        if let Some(sec_outcome) = security_outcomes_by_entry.remove(&outcome.entry_index) {
            let entry = &packages[outcome.entry_index];
            let name = &entry.name;
            let version = &entry.version;
            let safe_name = &outcome.safe_name;
            let safe_version = &outcome.safe_version;
            match sec_outcome {
                SecurityVerifyOutcome::DirectoryChanged(issue) => {
                    corrupted.push(issue);
                }
                SecurityVerifyOutcome::Checked {
                    cache,
                    link_differs,
                } => {
                    verified += u32::from(!files_changed);
                    if cache.is_some() || link_differs {
                        security_mismatches += 1;
                    }
                    if link_differs && !files_changed && !json_output {
                        install_ui::warn_untrusted(&format!(
                            "{safe_name}@{safe_version} — installed files differ from the store object (reinstall to repair)"
                        ));
                    }
                    let Some((cache, fix_result)) = cache else {
                        continue;
                    };
                    let label = match cache {
                        SecurityCacheState::Missing => "missing security cache",
                        SecurityCacheState::Outdated => "outdated security cache",
                        SecurityCacheState::NoIntegrity => {
                            "no integrity to bind its security cache to"
                        }
                        SecurityCacheState::Differs => "security analysis mismatch",
                    };
                    if let Some(fix_result) = fix_result {
                        let fixed = match fix_result {
                            Ok(()) => {
                                security_reanalyzed += 1;
                                true
                            }
                            Err(issue) => {
                                security_fix_failures += 1;
                                tracing::warn!("{issue}");
                                corrupted.push(issue);
                                false
                            }
                        };
                        if !json_output {
                            let status = if fixed { "fixed" } else { "fix failed" };
                            install_ui::warn_untrusted(&format!(
                                "{safe_name}@{safe_version} — {label} ({status})"
                            ));
                        }
                    } else if !json_output {
                        let hint = match cache {
                            SecurityCacheState::Missing => "use --fix to generate",
                            SecurityCacheState::Outdated | SecurityCacheState::Differs => {
                                "use --fix to refresh"
                            }
                            SecurityCacheState::NoIntegrity => "reinstall to repair",
                        };
                        install_ui::warn_untrusted(&format!("{name}@{version} — {label} ({hint})"));
                    }
                }
            }
        } else {
            verified += u32::from(!files_changed);
        }
    }

    if !json_output {
        lockfile_verification.print_scope();
    }

    // Distinguish
    // "store entries" (one per v1 dir + one per v2 link entry) from
    // "unique packages" (deduped on `(name, version)`). During v1↔v2
    // migration AND under multi-source-same-coords + cross-project
    // graph-key splits, the same `(name, version)` legitimately appears
    // multiple times in the merged input list — each entry is
    // independently verifiable bytes-on-disk and the count stays
    // truthful. Pre-fix the human-output line said "N packages
    // verified", which suggested unique-package inventory; the count
    // was inflated relative to that mental model and confused users
    // looking at an in-flight migration.
    //
    // Fix: present the entry count under the term "store entries" and
    // surface a secondary `unique_coords` count for both human and
    // JSON output. Optional duplication breakdown when the two
    // diverge.
    let (unique_coords, duplicated_count) = compute_verify_dedup_counts(&packages);

    // L56: `success` must reflect whether the store is healthy.
    // Pre-fix this was hard-coded to `true` and the process exit was
    // always 0, so a CI gate built on `lpm store verify --json` would
    // pass through corrupted entries. The exit signal tracks corruption
    // (missing/empty directories, missing package.json, name/version
    // mismatches, invalid package.json, integrity mismatches, malformed
    // v2 sidecars per L57). Security-analysis mismatches remain advisory
    // — they're a per-package cache refresh hint, not a corrupted-bytes
    // signal, and the human/JSON output already names them with a
    // `--fix` remediation pointer.
    let success = corrupted.is_empty();

    if json_output {
        let mut result = build_verify_envelope(
            success,
            deep,
            verified,
            unique_coords,
            duplicated_count,
            &corrupted,
            security_mismatches,
            security_reanalyzed,
        );
        if deep {
            result["linked_packages_compared"] = serde_json::json!(compared_links);
        }
        attach_cas_verification(&mut result, &cas_verification, deep);
        if v2_objects_checked > 0 {
            result["v2_objects"] = serde_json::json!({
                "checked": v2_objects_checked,
                "content_rehashed": v2_objects_content_rehashed,
                "metadata_only": v2_objects_metadata_only,
            });
            if deep
                && v2_objects_content_rehashed > 0
                && v2_objects_metadata_only == 0
                && cache_evicted_entries == 0
            {
                result["bytes_integrity_recomputed"] = serde_json::json!(true);
            }
        }
        if cache_evicted_entries > 0 {
            result["cache_evicted_entries"] = serde_json::json!(cache_evicted_entries);
            result["bytes_integrity_recomputed"] = serde_json::json!(false);
        }
        lockfile_verification.attach(&mut result, deep);
        println!("{}", serde_json::to_string_pretty(&result).unwrap());
    } else if corrupted.is_empty() {
        if referenced_objects_ok {
            if deep {
                if cache_evicted_entries > 0 {
                    install_ui::done_untrusted(&format!(
                        "Checked cached referenced objects ({cache_evicted_entries} self-contained {} not verified — global cache evicted)",
                        if cache_evicted_entries == 1 {
                            "entry"
                        } else {
                            "entries"
                        }
                    ));
                } else if v2_objects_metadata_only == 0 {
                    install_ui::done("Checked every referenced object hash");
                } else if v2_objects_content_rehashed == 0 {
                    install_ui::done_untrusted(&format!(
                        "Checked every referenced object metadata baseline ({v2_objects_metadata_only} v2 metadata-only)"
                    ));
                } else {
                    install_ui::done_untrusted(&format!(
                        "Checked every referenced object ({v2_objects_content_rehashed} content-rehashed, {v2_objects_metadata_only} metadata-only)"
                    ));
                }
            } else if cache_evicted_entries > 0 {
                install_ui::done_untrusted(&format!(
                    "Checked cached referenced object paths ({cache_evicted_entries} self-contained {} have no cached global copy)",
                    if cache_evicted_entries == 1 {
                        "entry"
                    } else {
                        "entries"
                    }
                ));
            } else {
                install_ui::done("Checked every referenced object path is present");
            }
        }
        // F4: noun is "store entries" (truthful for v1+v2 merged
        // walks); secondary `(N unique packages)` parenthetical when
        // the two counts differ — almost always during a store-version
        // migration or after a multi-source-same-coords install.
        let mut msg = if deep {
            if duplicated_count > 0 {
                format!(
                    "{verified} store entries verified ({unique_coords} unique packages, {duplicated_count} duplicated across store versions / graph keys), all OK"
                )
            } else {
                format!("{verified} store entries verified, all OK")
            }
        } else if duplicated_count > 0 {
            format!(
                "{verified} store entries present ({unique_coords} unique packages, {duplicated_count} duplicated across store versions / graph keys; markers only — run `lpm store verify --deep` to verify file contents)"
            )
        } else {
            format!(
                "{verified} store entries present (markers only — run `lpm store verify --deep` to verify file contents)"
            )
        };
        if deep && security_reanalyzed > 0 {
            msg.push_str(&format!(
                " ({security_reanalyzed} security cache{} refreshed)",
                if security_reanalyzed == 1 { "" } else { "s" }
            ));
        }
        if deep && security_mismatches > 0 && !fix {
            install_ui::warn_untrusted(&format!(
                "{verified} store entries verified, {security_mismatches} security analysis mismatch{} (use --fix to refresh)",
                if security_mismatches == 1 { "" } else { "es" }
            ));
        } else if deep && security_mismatches > 0 && fix {
            install_ui::warn_untrusted(&format!(
                "{verified} store entries verified, {security_mismatches} security analysis mismatch{} (fixed)",
                if security_mismatches == 1 { "" } else { "es" }
            ));
        } else if deep {
            install_ui::done_untrusted(&format!("Store verified · {msg}"));
        } else {
            install_ui::done_untrusted(&format!("Store presence checked · {msg}"));
        }
        if cache_evicted_entries > 0 {
            eprintln!(
                "  {}",
                install_ui::dim(&format!(
                    "Note: {cache_evicted_entries} self-contained project/global {} not verified (global cache evicted, for example after `lpm store clean`); run `lpm install --force` in a project or reinstall global tools (`lpm global remove <pkg> && lpm install -g <pkg>`) to repopulate the shared store and verify file contents.",
                    if cache_evicted_entries == 1 {
                        "entry was"
                    } else {
                        "entries were"
                    }
                ))
            );
        }
        if deep {
            // A clean exit doesn't attest to every byte on disk.
            eprintln!(
                "  {}",
                install_ui::dim(
                    "Note: --deep verifies v2 object file contents, compares linked v2 files with their store objects, and re-hashes v3 CAS blobs; v1 directories are checked by their markers only."
                )
            );
        }
    } else {
        install_ui::failed_untrusted(&format!("{} corrupted, {} OK", corrupted.len(), verified));
        for issue in &corrupted {
            install_ui::warn_untrusted(issue);
        }
        if deep && security_mismatches > 0 {
            let suffix = if fix && security_fix_failures > 0 {
                "fix failed"
            } else if fix {
                "fixed"
            } else {
                "use --fix to refresh"
            };
            install_ui::warn_untrusted(&format!(
                "{security_mismatches} security analysis mismatch{} ({suffix})",
                if security_mismatches == 1 { "" } else { "es" }
            ));
        }
        eprintln!();
        eprintln!(
            "    Fix: {} && {} (for global tools: {} && {})",
            "lpm cache prune --apply".bold(),
            "lpm install --force".bold(),
            "lpm global remove <pkg>".bold(),
            "lpm install -g <pkg>".bold()
        );
    }

    // L56: surface corruption to the process exit code so CI gates
    // built on `$?` see the failure too. JSON mode already wrote its
    // envelope to stdout (with `"success": false`); ExitCode is the
    // explicit "I've emitted my own output, just propagate status"
    // signal the top-level handler honours.
    if !success {
        return Err(LpmError::ExitCode(1));
    }

    Ok(())
}

fn print_verify_counts(counts: StoreVerifyCounts) {
    eprintln!(
        "  {} {} {} {} {} {} {} {} {} {} {} {}",
        install_ui::dim("links"),
        counts.links,
        install_ui::dim("/ objects"),
        counts.objects,
        install_ui::dim("/ sources"),
        counts.sources,
        install_ui::dim("/ trees"),
        counts.trees,
        install_ui::dim("/ blobs"),
        counts.blobs,
        install_ui::dim("/ materialized"),
        counts.materialized,
    );
}

fn attach_cas_verification(
    result: &mut serde_json::Value,
    verification: &lpm_store::v3::FileCasVerification,
    deep: bool,
) {
    let blob_integrity_recomputed = deep && verification.blobs_rehashed > 0;
    let check_kind = if deep { "content_hash" } else { "metadata" };
    result["bytes_integrity_recomputed"] = serde_json::json!(blob_integrity_recomputed);
    result["cas"] = serde_json::json!({
        "check_kind": check_kind,
        "sources": verification.sources,
        "trees": verification.trees,
        "blobs": verification.blobs,
        "blobs_rehashed": verification.blobs_rehashed,
        "materialized": verification.materialized,
        "orphaned_sources": verification.orphaned_sources,
        "orphaned_trees": verification.orphaned_trees,
        "orphaned_blobs": verification.orphaned_blobs,
        "orphaned_materialized": verification.orphaned_materialized,
        "blob_integrity_recomputed": blob_integrity_recomputed,
    });
}

/// derive the
/// `(unique_coords, duplicated_count)` pair from the merged store-version
/// entry list. Pure compute over already-walked input, factored out
/// for unit testability.
///
/// `unique_coords` counts distinct `(name, version)` pairs across the
/// whole list. `duplicated_count` is `entries.len() - unique_coords`,
/// surfaced separately so the human-output line can describe what
/// drove the divergence (almost always entries split across versions during a
/// migration or entries split across graph keys via
/// multi-source-same-coords").
/// Truncate `s` to at most `max_chars` Unicode scalar values, using
/// `chars().take(...)` so the slice always lands on a char boundary.
/// L59: the pre-fix integrity-preview formatter did `&s[..s.len().min(20)]`,
/// which can panic on non-ASCII when the byte boundary lands inside a
/// multibyte character — a tampered sidecar with a unicode SRI prefix
/// would crash the diagnostic path.
fn truncate_chars_safe(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn compute_verify_dedup_counts(entries: &[StoreVerifyEntry]) -> (usize, usize) {
    let mut seen = std::collections::HashSet::with_capacity(entries.len());
    for entry in entries {
        seen.insert((entry.name.as_str(), entry.version.as_str()));
    }
    let unique = seen.len();
    let duplicated = entries.len().saturating_sub(unique);
    (unique, duplicated)
}

/// Build the JSON envelope `lpm store verify --json` emits to stdout.
/// Pure compute over already-walked input, factored out so tests can
/// assert the contract directly without capturing stdout.
///
/// `legacy_check_kind` names basic presence vs. lockfile-marker consistency
/// for v1/v2 extracted entries. `check_kind` remains its compatibility alias.
/// [`attach_cas_verification`] records the distinct v3 CAS scope and flips
/// `bytes_integrity_recomputed` only when a deep pass actually re-hashed one
/// or more blobs.
#[allow(clippy::too_many_arguments)]
fn build_verify_envelope(
    success: bool,
    deep: bool,
    verified: u32,
    unique_coords: usize,
    duplicated_count: usize,
    corrupted: &[String],
    security_mismatches: u32,
    security_reanalyzed: u32,
) -> serde_json::Value {
    let check_kind = if deep {
        "lockfile_marker_consistency"
    } else {
        "presence"
    };
    let mut result = serde_json::json!({
        "success": success,
        "check_kind": check_kind,
        "legacy_check_kind": check_kind,
        "bytes_integrity_recomputed": false,
        // **F4** — `verified` was previously documented as "packages"
        // but counted store entries. Renamed to `entries_verified` to
        // match the actual semantic. `verified` retained as an alias
        // for one release window so JSON consumers (CI dashboards,
        // audit scripts) don't break overnight.
        "entries_verified": verified,
        "verified": verified,
        "unique_coords": unique_coords,
        "duplicated_entries": duplicated_count,
        "corrupted": corrupted.len(),
        "issues": corrupted,
    });
    if deep {
        result["securityMismatches"] = serde_json::json!(security_mismatches);
        result["securityReanalyzed"] = serde_json::json!(security_reanalyzed);
    }
    result
}

fn list_v1_verify_entries(store: &PackageStore) -> Result<Vec<StoreVerifyEntry>, LpmError> {
    let store_dir = store.root().join("v1");
    if !store_dir.exists() {
        return Ok(Vec::new());
    }

    let mut packages = Vec::new();
    for entry in std::fs::read_dir(&store_dir)? {
        let entry = entry?;
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path)?;
        if !metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata) {
            continue;
        }

        let dir_name = entry.file_name().to_string_lossy().to_string();
        if dir_name.contains(".tmp.") {
            continue;
        }

        let Some(at_pos) = dir_name.rfind('@') else {
            continue;
        };

        let name = dir_name[..at_pos].replace('+', "/");
        let version = dir_name[at_pos + 1..].to_string();
        if name.is_empty() || version.is_empty() {
            continue;
        }

        let dir = store.package_dir(&name, &version);
        packages.push(StoreVerifyEntry {
            name,
            version,
            dir,
            inline_integrity: None,
            object_path: None,
            store_version: None,
            tree_digest: None,
            unshared: false,
            local_virtual_store_root: None,
        });
    }

    packages.sort_by(|a, b| (a.name.as_str(), a.version.as_str()).cmp(&(&b.name, &b.version)));
    Ok(packages)
}

/// The link entries of one virtual store, as `lpm store verify` walks them.
struct VirtualVerifyListing {
    /// Entries backed by a store object, whose content verify checks. Each
    /// link's sidecar (`.lpm-link-meta.json`) supplies `(name, version,
    /// source_sri)` directly; the materialized package dir is
    /// `<link>/node_modules/<name>/`. Two links sharing `(name, version)`
    /// are verified independently.
    packages: Vec<StoreVerifyEntry>,
    /// Every link directory whose sidecar was missing, malformed,
    /// schema-mismatched or carried an unsafe name, or whose shape
    /// disagrees with it. The caller folds these into the corruption list.
    issues: Vec<String>,
    /// Well-formed entries that link a local folder: they hold no store
    /// content, so verify checks only that each is still a link.
    linked_directories: usize,
}

impl VirtualVerifyListing {
    fn links(&self) -> usize {
        self.packages.len() + self.issues.len() + self.linked_directories
    }
}

fn list_v2_verify_entries(lpm_root: &LpmRoot) -> Result<VirtualVerifyListing, LpmError> {
    list_virtual_verify_entries(lpm_root, lpm_store::StoreVersion::V2)
}

fn list_virtual_verify_entries(
    lpm_root: &LpmRoot,
    store_version: lpm_store::StoreVersion,
) -> Result<VirtualVerifyListing, LpmError> {
    let store_v2 = lpm_store::v2::Store::from_lpm_root_for_version(lpm_root, store_version);
    let mut packages = Vec::new();
    let mut issues = Vec::new();
    let mut linked_directories = 0usize;
    // Link directory names live under the user's store root but may have
    // been planted by a hostile same-user writer, and error text can carry
    // sidecar bytes (filename / parse-position previews).
    let dir_name = |link_dir: &std::path::Path| {
        link_dir.file_name().map_or_else(
            || link_dir.display().to_string(),
            |s| s.to_string_lossy().into_owned(),
        )
    };
    for (link_dir, result) in store_v2.iter_link_entries_for_verify()? {
        match result {
            Ok(meta) => {
                let pkg_dir = link_dir.join("node_modules").join(&meta.name);
                if meta.linked_directory {
                    match std::fs::symlink_metadata(&pkg_dir) {
                        Ok(metadata) if lpm_common::is_symlink_or_junction(&metadata) => {
                            linked_directories += 1;
                        }
                        _ => issues.push(format!(
                            "{store_version} link {} — linked entry is not a link to its folder",
                            sanitize_for_terminal(&dir_name(&link_dir)),
                        )),
                    }
                    continue;
                }
                packages.push(StoreVerifyEntry {
                    name: meta.name,
                    version: meta.version,
                    dir: pkg_dir,
                    inline_integrity: Some(meta.source_sri),
                    object_path: Some(meta.object_path),
                    store_version: Some(store_version),
                    tree_digest: meta.tree_digest,
                    unshared: meta.unshared,
                    local_virtual_store_root: None,
                });
            }
            Err(e) => {
                issues.push(format!(
                    "{store_version} link {} — sidecar unreadable: {}",
                    sanitize_for_terminal(&dir_name(&link_dir)),
                    sanitize_for_terminal(&e.to_string())
                ));
            }
        }
    }
    packages.sort_by(|a, b| {
        (a.name.as_str(), a.version.as_str(), a.dir.as_path()).cmp(&(
            &b.name,
            &b.version,
            b.dir.as_path(),
        ))
    });
    issues.sort();
    Ok(VirtualVerifyListing {
        packages,
        issues,
        linked_directories,
    })
}

fn list_project_local_verify_entries(lpm_root: &LpmRoot) -> VirtualVerifyListing {
    let mut candidate_projects: Vec<std::path::PathBuf> =
        lpm_common::known_projects::load(&lpm_root.known_projects())
            .projects
            .into_iter()
            .map(|entry| entry.path)
            .collect();
    if let Ok(cwd) = std::env::current_dir() {
        candidate_projects.push(cwd);
    }

    let mut visited_stores: HashSet<std::path::PathBuf> = HashSet::new();
    let mut packages = Vec::new();
    let mut issues = Vec::new();
    let mut linked_directories = 0usize;

    for project in candidate_projects {
        let manifest = lpm_linker::v2::ProjectOwnershipManifest::read_from(&project);
        let global_version = manifest
            .as_ref()
            .and_then(|manifest| manifest.virtual_store_rel.as_deref())
            .and_then(lpm_linker::v2::parse_global_virtual_store_rel_tag);
        if let (Some(manifest), Some(version)) = (&manifest, global_version) {
            let links = lpm_store::v2::StoreV2Paths::from_lpm_root_for_version(lpm_root, version)
                .links_root();
            for store_key in &manifest.store_keys {
                let is_there = links.join(store_key).symlink_metadata().is_ok_and(|entry| {
                    entry.is_dir() && !lpm_common::is_symlink_or_junction(&entry)
                });
                if !is_there {
                    issues.push(format!(
                        "global link {} — used by {} but missing",
                        sanitize_for_terminal(store_key),
                        sanitize_for_terminal(&project.display().to_string()),
                    ));
                }
            }
            continue;
        }
        let (store_root, _) = lpm_linker::v2::resolve_installed_virtual_store_root(&project);
        let Ok(meta) = store_root.symlink_metadata() else {
            continue;
        };
        if !meta.is_dir() || lpm_common::is_symlink_or_junction(&meta) {
            continue;
        }
        let Ok(canonical_store) = store_root.canonicalize() else {
            continue;
        };
        // Reconcile the project's ownership manifest so deleted owned graph
        // directories in `node_modules/.lpm/` are flagged instead of silently
        // skipped.
        if let Some(manifest) = manifest
            && manifest
                .resolve_virtual_store_root(&project)
                .and_then(|p| p.canonicalize().ok())
                .as_deref()
                == Some(canonical_store.as_path())
        {
            for store_key in &manifest.store_keys {
                let key_dir = canonical_store.join(store_key);
                match key_dir.symlink_metadata() {
                    Ok(md) if md.is_dir() && !lpm_common::is_symlink_or_junction(&md) => {}
                    _ => {
                        issues.push(format!(
                                "project-local link {} — referenced by ownership manifest but missing or invalid",
                                sanitize_for_terminal(store_key),
                            ));
                    }
                }
            }
        }
        if !visited_stores.insert(canonical_store.clone()) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&canonical_store) else {
            continue;
        };
        for entry in entries.flatten() {
            let link_dir = entry.path();
            let Ok(entry_meta) = link_dir.symlink_metadata() else {
                continue;
            };
            if !entry_meta.is_dir() || lpm_common::is_symlink_or_junction(&entry_meta) {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with('.') || name_str == "node_modules" {
                continue;
            }
            match lpm_store::v2::LinkMeta::read_from(&link_dir) {
                Ok(meta) => {
                    let pkg_dir = link_dir.join("node_modules").join(&meta.name);
                    if meta.linked_directory {
                        match std::fs::symlink_metadata(&pkg_dir) {
                            Ok(md) if lpm_common::is_symlink_or_junction(&md) => {
                                linked_directories += 1;
                            }
                            _ => issues.push(format!(
                                "project-local link {} — linked entry is not a link to its folder",
                                sanitize_for_terminal(&name_str),
                            )),
                        }
                        continue;
                    }
                    // Preserve the entry's original v2 vs v3 generation based on
                    // its own sidecar metadata (`tree_digest` is populated iff
                    // the link came from v3 CAS), rather than guessing from
                    // whichever global cache generation currently exists.
                    let store_version = if meta.tree_digest.is_some() {
                        lpm_store::StoreVersion::V3
                    } else {
                        lpm_store::StoreVersion::V2
                    };
                    packages.push(StoreVerifyEntry {
                        name: meta.name,
                        version: meta.version,
                        dir: pkg_dir,
                        inline_integrity: Some(meta.source_sri),
                        object_path: Some(meta.object_path),
                        store_version: Some(store_version),
                        tree_digest: meta.tree_digest,
                        unshared: meta.unshared,
                        local_virtual_store_root: Some(canonical_store.clone()),
                    });
                }
                Err(e) => {
                    issues.push(format!(
                        "project-local link {} — sidecar unreadable: {}",
                        sanitize_for_terminal(&name_str),
                        sanitize_for_terminal(&e.to_string())
                    ));
                }
            }
        }
    }
    packages.sort_by(|a, b| {
        (a.name.as_str(), a.version.as_str(), a.dir.as_path()).cmp(&(
            &b.name,
            &b.version,
            b.dir.as_path(),
        ))
    });
    issues.sort();
    issues.dedup();
    VirtualVerifyListing {
        packages,
        issues,
        linked_directories,
    }
}

fn list_virtual_object_paths(
    lpm_root: &LpmRoot,
    store_version: lpm_store::StoreVersion,
) -> Result<HashSet<(lpm_store::StoreVersion, String)>, LpmError> {
    let store_v2 = lpm_store::v2::Store::from_lpm_root_for_version(lpm_root, store_version);
    let mut object_paths = HashSet::new();
    maintenance::verify_object_directories(
        &lpm_root
            .store_root()
            .join(store_version.to_string())
            .join("objects"),
    )?;
    for (_, segment) in store_v2.iter_object_dirs()? {
        object_paths.insert((store_version, format!("objects/{segment}")));
    }
    for segment in store_v2.adopted_object_segments()? {
        object_paths.insert((store_version, format!("objects/{segment}")));
    }
    Ok(object_paths)
}

/// Compare two behavioral analyses for equivalence (ignoring timestamps and metadata).
///
/// Returns `true` if the actual tag values match. Differences in `analyzedAt`,
/// `meta.filesScanned`, or `meta.bytesScanned` are expected and ignored.
fn security_analysis_matches(
    cached: &lpm_security::behavioral::PackageAnalysis,
    fresh: &lpm_security::behavioral::PackageAnalysis,
) -> bool {
    cached.source == fresh.source
        && cached.supply_chain == fresh.supply_chain
        && cached.manifest == fresh.manifest
}

fn write_security_cache_for_verify_in_dir(
    dir: &cap_std::fs::Dir,
    fresh: &lpm_security::behavioral::PackageAnalysis,
    source_integrity: &str,
    safe_name: &str,
    safe_version: &str,
) -> Result<(), String> {
    lpm_security::behavioral::write_cached_analysis_atomic_in_dir(dir, fresh, source_integrity)
        .map_err(|e| {
            format!(
                "{safe_name}@{safe_version} — failed to write .lpm-security.json: {}",
                sanitize_for_terminal(&e.to_string())
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ─── Store verify ────────────────────────────────────────────────

    fn make_test_analysis() -> lpm_security::behavioral::PackageAnalysis {
        lpm_security::behavioral::PackageAnalysis {
            version: 1,
            analyzed_at: "T00:00:00Z".to_string(),
            source: lpm_security::behavioral::source::SourceTags::default(),
            supply_chain: lpm_security::behavioral::supply_chain::SupplyChainTags::default(),
            manifest: lpm_security::behavioral::manifest::ManifestTags::default(),
            meta: lpm_security::behavioral::AnalysisMeta::default(),
        }
    }

    fn test_tarball(name: &str, version: &str) -> Vec<u8> {
        use std::io::Write;

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let content = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/package.json", content.as_bytes())
                .unwrap();
            builder.finish().unwrap();
        }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&tar_data).unwrap();
        encoder.finish().unwrap()
    }

    fn seed_v2_verify_entry(
        lpm_root: &LpmRoot,
        name: &str,
        version: &str,
        create_object: bool,
    ) -> (String, String) {
        use lpm_store::v2::link_meta::LinkMeta;

        let store_v2 = lpm_store::v2::Store::from_lpm_root(lpm_root);
        let sri = lpm_store::compute_sri_hash(format!("{name}@{version}").as_bytes());
        let object_path = store_v2.paths().relative_object_path(&sri).unwrap();

        if create_object {
            store_v2
                .extract_object(&sri, &test_tarball(name, version))
                .unwrap();
        }

        let link_key = format!("{name}@{version}+0123456789abcdef");
        let link_dir = store_v2.paths().links_root().join(&link_key);
        let pkg_dir = link_dir.join("node_modules").join(name);
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            format!(r#"{{"name":"{name}","version":"{version}"}}"#),
        )
        .unwrap();
        std::fs::write(pkg_dir.join("index.js"), "// nothing").unwrap();

        let now = lpm_common::Timestamp::now();
        let meta: LinkMeta = serde_json::from_value(serde_json::json!({
            "schema": 1,
            "graph_key": link_key,
            "graph_key_digest_hex":
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "name": name,
            "version": version,
            "source_sri": sri,
            "object_path": object_path,
            "deps": [],
            "platform": { "os": "darwin", "cpu": "arm64", "libc": null },
            "created_at": now,
            "last_referenced_at": now,
        }))
        .unwrap();
        meta.write_to(&link_dir).unwrap();

        (sri, object_path)
    }

    #[test]
    fn security_analysis_matches_identical() {
        let a = make_test_analysis();
        let b = a.clone();
        assert!(security_analysis_matches(&a, &b));
    }

    #[test]
    fn security_analysis_mismatch_detected() {
        let a = make_test_analysis();
        let mut b = a.clone();
        b.source.eval = true;
        assert!(!security_analysis_matches(&a, &b));
    }

    #[test]
    fn security_analysis_ignores_timestamp_differences() {
        let a = make_test_analysis();
        let mut b = a.clone();
        b.analyzed_at = "T12:00:00Z".to_string();
        b.meta.files_scanned = 999;
        // Timestamps and meta are ignored — only tags matter
        assert!(security_analysis_matches(&a, &b));
    }

    // ─── Store verify --fix end-to-end ─────────────────────────────

    #[test]
    fn verify_deep_without_fix_does_not_mutate_cache() {
        let dir = tempfile::tempdir().unwrap();
        let store = PackageStore::at(dir.path().join("store"));

        // Create a package with a source file (so analysis can detect something)
        let pkg_dir = dir.path().join("store").join("v1").join("test-pkg@1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            r#"{"name":"test-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(pkg_dir.join("index.js"), "eval('hello')").unwrap();
        let sri = lpm_store::compute_sri_hash(b"test-pkg@1.0.0");
        std::fs::write(pkg_dir.join(".integrity"), &sri).unwrap();

        // Write a stale security cache with mismatched tags (eval=false when file has eval)
        let stale = make_test_analysis();
        lpm_security::behavioral::write_cached_analysis(&pkg_dir, &stale, &sri).unwrap();
        let before = std::fs::read_to_string(pkg_dir.join(".lpm-security.json")).unwrap();

        // Verify without --fix: should NOT rewrite the cache
        run_verify(&LpmRoot::from_dir(dir.path()), &store, true, false, true).unwrap();
        let after = std::fs::read_to_string(pkg_dir.join(".lpm-security.json")).unwrap();
        assert_eq!(
            before, after,
            "verify without --fix must not mutate .lpm-security.json"
        );
    }

    #[test]
    fn verify_deep_with_fix_rewrites_stale_cache() {
        let dir = tempfile::tempdir().unwrap();
        let store = PackageStore::at(dir.path().join("store"));

        // Create a package with a source file that triggers eval detection
        let pkg_dir = dir.path().join("store").join("v1").join("test-pkg@1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            r#"{"name":"test-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(pkg_dir.join("index.js"), "eval('hello')").unwrap();
        let sri = lpm_store::compute_sri_hash(b"test-pkg@1.0.0");
        std::fs::write(pkg_dir.join(".integrity"), &sri).unwrap();

        // Write a stale security cache with all-default tags
        let stale = make_test_analysis();
        lpm_security::behavioral::write_cached_analysis(&pkg_dir, &stale, &sri).unwrap();
        let before = std::fs::read_to_string(pkg_dir.join(".lpm-security.json")).unwrap();

        // Verify WITH --fix: should rewrite the cache
        run_verify(&LpmRoot::from_dir(dir.path()), &store, true, true, true).unwrap();
        let after = std::fs::read_to_string(pkg_dir.join(".lpm-security.json")).unwrap();
        assert_ne!(
            before, after,
            "verify with --fix must rewrite stale .lpm-security.json"
        );
    }

    #[test]
    fn verify_deep_no_fix_reports_missing_cache() {
        let dir = tempfile::tempdir().unwrap();
        let store = PackageStore::at(dir.path().join("store"));

        // Create a package WITHOUT any security cache
        let pkg_dir = dir.path().join("store").join("v1").join("test-pkg@1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            r#"{"name":"test-pkg","version":"1.0.0"}"#,
        )
        .unwrap();

        // Verify without --fix: should not create the cache file
        run_verify(&LpmRoot::from_dir(dir.path()), &store, true, false, true).unwrap();
        assert!(
            !pkg_dir.join(".lpm-security.json").exists(),
            "verify without --fix must not create .lpm-security.json"
        );
    }

    #[test]
    fn verify_deep_fix_creates_missing_cache() {
        let dir = tempfile::tempdir().unwrap();
        let store = PackageStore::at(dir.path().join("store"));

        // Create a package WITHOUT any security cache
        let pkg_dir = dir.path().join("store").join("v1").join("test-pkg@1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            r#"{"name":"test-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            pkg_dir.join(".integrity"),
            lpm_store::compute_sri_hash(b"test-pkg@1.0.0"),
        )
        .unwrap();

        // Verify WITH --fix: should create the cache file
        run_verify(&LpmRoot::from_dir(dir.path()), &store, true, true, true).unwrap();
        assert!(
            pkg_dir.join(".lpm-security.json").exists(),
            "verify with --fix must create .lpm-security.json"
        );
    }

    /// Pre-fix,
    /// `run_verify` walked `<store>/v1/` only. Under v2 the v1 dir
    /// doesn't exist, so the command silently reported zero packages
    /// even when hundreds of links sat in `<store>/v2/links/`. This
    /// test seeds a single v2 link entry (sidecar + node_modules dir +
    /// package.json) and asserts:
    ///   1. `list_v2_verify_entries` enumerates the link entry exactly.
    ///   2. `run_verify` walks the entry without error.
    ///   3. The integrity check uses the sidecar's `source_sri`
    ///      directly (no `.integrity` file in v2 link dirs).
    ///
    /// Walking `populate_link_entry` would require an extracted object
    /// directory + the full materialization pipeline; this test
    /// short-circuits by writing the sidecar via `LinkMeta::write_to`
    /// directly. Same on-disk shape, smaller test surface — and it
    /// pins the contract `iter_link_entries` consumes.
    #[test]
    fn verify_walks_v2_link_entries() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = LpmRoot::from_dir(dir.path());
        let store = PackageStore::at(dir.path().join("store"));
        let (sri, object_path) = seed_v2_verify_entry(&lpm_root, "test-pkg", "1.0.0", true);

        // Step 1: the v2 walker enumerates the entry.
        let VirtualVerifyListing {
            packages: entries,
            issues: sidecar_issues,
            ..
        } = list_v2_verify_entries(&lpm_root).unwrap();
        assert!(sidecar_issues.is_empty(), "no sidecar issues expected");
        assert_eq!(
            entries.len(),
            1,
            "v2 walker must report the seeded link entry"
        );
        assert_eq!(entries[0].name, "test-pkg");
        assert_eq!(entries[0].version, "1.0.0");
        assert_eq!(entries[0].inline_integrity.as_deref(), Some(sri.as_str()));
        assert_eq!(
            entries[0].object_path.as_deref(),
            Some(object_path.as_str())
        );
        assert!(entries[0].dir.ends_with("node_modules/test-pkg"));

        // Step 2: end-to-end `run_verify` (deep mode, no fix). The
        // entry passes every check — directory exists, package.json
        // present, name/version match — and the call returns Ok.
        // Pre-S4-fix, this assertion would still pass (verify silently
        // walks no packages and reports "Store is empty"), but step 1
        // above caught the missing enumeration. The test exists for
        // both signals.
        run_verify(&lpm_root, &store, true, false, true)
            .expect("verify must complete cleanly with one v2 entry");
    }

    /// sanity-check that v1 and
    /// v2 entries verify side-by-side without one shadowing the other.
    /// A user mid-migration (some packages installed under v1, others
    /// under v2) sees both walked.
    #[test]
    fn verify_walks_v1_and_v2_entries_concurrently() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = LpmRoot::from_dir(dir.path());
        let store = PackageStore::at(dir.path().join("store"));

        // Seed a v1 entry.
        let v1_pkg_dir = dir.path().join("store").join("v1").join("v1-pkg@1.0.0");
        std::fs::create_dir_all(&v1_pkg_dir).unwrap();
        std::fs::write(
            v1_pkg_dir.join("package.json"),
            r#"{"name":"v1-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(v1_pkg_dir.join(".integrity"), "sha512-v1-test").unwrap();

        // Seed a v2 entry.
        seed_v2_verify_entry(&lpm_root, "v2-pkg", "2.0.0", true);

        let v1_entries = list_v1_verify_entries(&store).unwrap();
        let VirtualVerifyListing {
            packages: v2_entries,
            issues: v2_issues,
            ..
        } = list_v2_verify_entries(&lpm_root).unwrap();
        assert_eq!(v1_entries.len(), 1);
        assert_eq!(v2_entries.len(), 1);
        assert!(v2_issues.is_empty(), "no sidecar issues expected");
        assert_eq!(v1_entries[0].name, "v1-pkg");
        assert_eq!(v2_entries[0].name, "v2-pkg");
        // V1 entries leave inline_integrity None; the verify loop
        // falls back to `read_stored_integrity`. V2 entries carry
        // it pre-resolved.
        assert!(v1_entries[0].inline_integrity.is_none());
        assert!(v2_entries[0].inline_integrity.is_some());

        run_verify(&lpm_root, &store, true, false, true)
            .expect("verify must walk both v1 and v2 entries");
    }

    #[test]
    fn verify_returns_exit_code_when_v2_referenced_object_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = LpmRoot::from_dir(dir.path());
        let store = PackageStore::at(dir.path().join("store"));

        seed_v2_verify_entry(&lpm_root, "missing-object", "1.0.0", false);

        let err = run_verify(&lpm_root, &store, false, false, true)
            .expect_err("missing referenced v2 object must surface as Err");
        assert!(matches!(err, LpmError::ExitCode(1)), "got: {err:?}");
    }

    /// L56: corrupted entries must surface as `LpmError::ExitCode(1)`
    /// so CI gates built on `$?` see the failure. Pre-fix the function
    /// returned `Ok(())` regardless of how many corrupted entries it
    /// found.
    #[test]
    fn verify_returns_exit_code_when_corrupted_entries_present() {
        let dir = tempfile::tempdir().unwrap();
        let store = PackageStore::at(dir.path().join("store"));

        // Seed a v1 entry that's missing package.json.
        let pkg_dir = dir.path().join("store").join("v1").join("test-pkg@1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(pkg_dir.join("README.md"), "no manifest").unwrap();

        let err = run_verify(&LpmRoot::from_dir(dir.path()), &store, false, false, true)
            .expect_err("corrupted entry must surface as Err");
        assert!(
            matches!(err, LpmError::ExitCode(1)),
            "expected ExitCode(1), got {err:?}"
        );
    }

    /// L57: a v2 link directory with a malformed sidecar must reach
    /// the verifier's corrupted list. Pre-fix `iter_link_entries`
    /// silently filtered these out and verify reported "Store is
    /// empty" or whatever count remained.
    #[test]
    fn verify_reports_malformed_v2_sidecar_as_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = LpmRoot::from_dir(dir.path());

        // Seed a v2 link directory with a broken sidecar.
        let v2_links_root = dir.path().join("store").join("v2").join("links");
        let link_dir = v2_links_root.join("broken-pkg@1.0.0+0123456789abcdef");
        std::fs::create_dir_all(&link_dir).unwrap();
        std::fs::write(link_dir.join(".lpm-link-meta.json"), b"{not valid json").unwrap();

        let VirtualVerifyListing {
            packages: entries,
            issues: sidecar_issues,
            ..
        } = list_v2_verify_entries(&lpm_root).unwrap();
        assert!(entries.is_empty(), "malformed entry must not be verified");
        assert_eq!(sidecar_issues.len(), 1, "got: {sidecar_issues:?}");
        assert!(
            sidecar_issues[0].contains("broken-pkg"),
            "issue must name the affected link directory: {}",
            sidecar_issues[0]
        );
        assert!(
            sidecar_issues[0].contains("sidecar unreadable"),
            "issue must describe the failure type: {}",
            sidecar_issues[0]
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_counts_a_linked_member_entry_and_reports_one_that_holds_files() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_root = LpmRoot::from_dir(dir.path());
        let store = PackageStore::at(dir.path().join("store"));
        let store_v2 = lpm_store::v2::Store::from_lpm_root(&lpm_root);
        let member = dir.path().join("workspace/packages/member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            member.join("package.json"),
            br#"{"name":"member","version":"1.0.0"}"#,
        )
        .unwrap();
        let key = std::sync::Arc::new(lpm_store::v2::GraphKey::derive(
            &lpm_store::v2::GraphKeyInputs::new(
                "member",
                "1.0.0",
                lpm_store::v2::PlatformTuple::current(),
                lpm_store::v2::LinkerModeTag::Isolated,
            ),
        ));
        store_v2
            .populate_linked_directory_entry(lpm_store::v2::LinkedDirectoryEntryRequest {
                graph_key: std::sync::Arc::clone(&key),
                source_sri: lpm_store::compute_sri_hash(b"linked/member"),
                directory: member,
                platform: std::sync::Arc::new(lpm_store::v2::LinkMetaPlatform {
                    os: "darwin".to_string(),
                    cpu: "arm64".to_string(),
                    libc: None,
                }),
            })
            .unwrap();

        let listing = list_v2_verify_entries(&lpm_root).unwrap();
        assert!(listing.packages.is_empty());
        assert!(listing.issues.is_empty(), "{:?}", listing.issues);
        assert_eq!(listing.linked_directories, 1);
        assert_eq!(listing.links(), 1);
        run_verify(&lpm_root, &store, true, false, true)
            .expect("a linked member entry holds no store content to verify");

        let package_dir = store_v2.paths().link_package_dir(&key);
        std::fs::remove_file(&package_dir).unwrap();
        std::fs::create_dir_all(&package_dir).unwrap();
        let listing = list_v2_verify_entries(&lpm_root).unwrap();
        assert_eq!(listing.issues.len(), 1, "{:?}", listing.issues);
        assert!(
            listing.issues[0].contains("linked entry is not a link to its folder"),
            "{}",
            listing.issues[0]
        );
    }

    /// L57: malformed sidecars must drive the same `ExitCode(1)` exit
    /// as v1 corruption — proves the L56 + L57 contracts compose.
    #[test]
    fn verify_returns_exit_code_when_v2_sidecar_malformed() {
        let dir = tempfile::tempdir().unwrap();
        let store = PackageStore::at(dir.path().join("store"));

        let link_dir = dir
            .path()
            .join("store")
            .join("v2")
            .join("links")
            .join("broken-pkg@1.0.0+0123456789abcdef");
        std::fs::create_dir_all(&link_dir).unwrap();
        std::fs::write(link_dir.join(".lpm-link-meta.json"), b"{not valid json").unwrap();

        let err = run_verify(&LpmRoot::from_dir(dir.path()), &store, false, false, true)
            .expect_err("malformed v2 sidecar must surface as Err");
        assert!(matches!(err, LpmError::ExitCode(1)), "got: {err:?}");
    }

    /// L59: `truncate_chars_safe` slices on char boundaries — a
    /// poisoned non-ASCII SRI prefix won't panic the diagnostic path
    /// the way the pre-fix `&s[..s.len().min(20)]` did.
    #[test]
    fn truncate_chars_safe_handles_non_ascii_without_panic() {
        // Each 'é' is two bytes; 30 of them is 60 bytes — pre-fix
        // `&s[..20]` would slice mid-codepoint and panic.
        let s = "é".repeat(30);
        let preview = truncate_chars_safe(&s, 20);
        assert_eq!(preview.chars().count(), 20);
    }

    /// L59: shorter strings pass through unchanged so the helper
    /// doesn't over-trim legit short integrity prefixes.
    #[test]
    fn truncate_chars_safe_keeps_short_strings_intact() {
        assert_eq!(truncate_chars_safe("sha512-abc", 20), "sha512-abc");
        assert_eq!(truncate_chars_safe("", 20), "");
    }

    /// L59: when a package's directory name carries ESC/BEL/control
    /// bytes, sanitize_for_terminal scrubs them before the corruption
    /// issue is appended. Renders the post-fix invariant via the
    /// public sanitizer applied to the same bytes the verifier reads.
    #[test]
    fn verify_strings_pass_through_terminal_sanitizer() {
        let raw = "pkg\x1b]8;;file:///etc/passwd\x07evil";
        let safe = sanitize_for_terminal(raw);
        assert!(!safe.contains('\x1b'), "ESC byte must be scrubbed");
        assert!(!safe.contains('\x07'), "BEL byte must be scrubbed");
        // Printable surrounding characters survive.
        assert!(safe.starts_with("pkg"));
        assert!(safe.ends_with("evil"));
    }

    /// The base envelope distinguishes basic presence from deep marker
    /// consistency. CAS verification adds the exact byte-integrity result.
    #[test]
    fn verify_envelope_defers_bytes_integrity_to_cas_verification() {
        let basic = build_verify_envelope(true, false, 3, 3, 0, &[], 0, 0);
        assert_eq!(basic["check_kind"].as_str(), Some("presence"));
        assert_eq!(basic["legacy_check_kind"].as_str(), Some("presence"));
        assert_eq!(basic["bytes_integrity_recomputed"].as_bool(), Some(false));
        assert!(
            basic.get("securityMismatches").is_none(),
            "basic mode omits security fields"
        );

        let deep = build_verify_envelope(true, true, 3, 3, 0, &[], 0, 0);
        assert_eq!(
            deep["check_kind"].as_str(),
            Some("lockfile_marker_consistency")
        );
        assert_eq!(deep["bytes_integrity_recomputed"].as_bool(), Some(false));
        assert_eq!(
            deep["legacy_check_kind"].as_str(),
            Some("lockfile_marker_consistency")
        );
        assert_eq!(deep["securityMismatches"].as_u64(), Some(0));
        assert_eq!(deep["securityReanalyzed"].as_u64(), Some(0));
    }

    #[test]
    fn deep_cas_verification_reports_actual_blob_rehashing() {
        let mut envelope = build_verify_envelope(true, true, 0, 0, 0, &[], 0, 0);
        let verification = lpm_store::v3::FileCasVerification {
            blobs: 2,
            blobs_rehashed: 2,
            ..Default::default()
        };

        attach_cas_verification(&mut envelope, &verification, true);

        assert_eq!(envelope["bytes_integrity_recomputed"].as_bool(), Some(true));
        assert_eq!(envelope["cas"]["check_kind"].as_str(), Some("content_hash"));
        assert_eq!(
            envelope["cas"]["blob_integrity_recomputed"].as_bool(),
            Some(true)
        );
    }

    #[test]
    fn cas_metadata_keeps_store_verify_out_of_the_empty_store_path() {
        let counts = StoreVerifyCounts {
            links: 0,
            objects: 0,
            sources: 0,
            trees: 1,
            blobs: 0,
            materialized: 0,
        };

        assert!(!counts.is_empty());
    }

    /// Corrupted entries surface in the JSON envelope with
    /// `success: false` AND the new `check_kind` / bytes flag — the
    /// "verify returns ExitCode(1) on corruption" contract composes
    /// with the renamed scope.
    #[test]
    fn verify_envelope_surfaces_corruption_with_consistent_check_kind() {
        let issues = vec!["pkg@1.0.0 — missing package.json".to_string()];
        let env = build_verify_envelope(false, true, 5, 5, 0, &issues, 0, 0);
        assert_eq!(env["success"].as_bool(), Some(false));
        assert_eq!(env["corrupted"].as_u64(), Some(1));
        assert_eq!(
            env["check_kind"].as_str(),
            Some("lockfile_marker_consistency")
        );
        assert_eq!(env["bytes_integrity_recomputed"].as_bool(), Some(false));
        assert_eq!(env["issues"][0].as_str(), issues[0].as_str().into());
    }

    /// L56: a clean store must continue to return Ok — proves the
    /// success contract widens for corruption only, not blanket.
    #[test]
    fn verify_returns_ok_for_clean_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = PackageStore::at(dir.path().join("store"));

        // Seed one healthy v1 entry.
        let pkg_dir = dir.path().join("store").join("v1").join("ok-pkg@1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            r#"{"name":"ok-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(pkg_dir.join("index.js"), "// nothing").unwrap();

        run_verify(&LpmRoot::from_dir(dir.path()), &store, false, false, true)
            .expect("clean store must verify Ok");
    }

    // ─── F4 — verify dedup-count contract ───────────────────────────

    fn verify_entry_stub(name: &str, version: &str) -> StoreVerifyEntry {
        StoreVerifyEntry {
            name: name.to_string(),
            version: version.to_string(),
            dir: std::path::PathBuf::from(format!("/tmp/{name}@{version}")),
            inline_integrity: None,
            object_path: None,
            store_version: None,
            tree_digest: None,
            unshared: false,
            local_virtual_store_root: None,
        }
    }

    /// Empty input — no entries, no duplicates, no unique coords. The
    /// run_verify empty-store branch short-circuits before this is
    /// called in production, but the helper must still be safe to
    /// invoke on an empty slice.
    #[test]
    fn f4_compute_verify_dedup_counts_empty() {
        assert_eq!(compute_verify_dedup_counts(&[]), (0, 0));
    }

    /// All entries have distinct coords — `duplicated_count` is 0
    /// and the human-output line falls into the "no duplication"
    /// branch (no parenthetical secondary count).
    #[test]
    fn f4_compute_verify_dedup_counts_all_distinct() {
        let entries = vec![
            verify_entry_stub("a", "1.0.0"),
            verify_entry_stub("b", "2.0.0"),
            verify_entry_stub("c", "3.0.0"),
        ];
        let (unique, duplicated) = compute_verify_dedup_counts(&entries);
        assert_eq!(unique, 3);
        assert_eq!(duplicated, 0);
    }

    /// **The load-bearing F4 case.** A `(name, version)` legitimately
    /// shows up in BOTH v1 (post-migration) and v2 (post-install) for
    /// the same package — each entry is independently verifiable, the
    /// `verified` count stays accurate, but `unique_coords` reports
    /// the user-meaningful "actual distinct packages on disk" number.
    /// Without this distinction the human-output line said
    /// "{N} packages verified" where N was double-counted.
    #[test]
    fn f4_compute_verify_dedup_counts_dedupe_v1_v2_overlap() {
        let entries = vec![
            // v1 + v2 entry for the same package — the migration
            // overlap case.
            verify_entry_stub("lodash", "4.17.21"),
            verify_entry_stub("lodash", "4.17.21"),
            // A standalone package (no overlap).
            verify_entry_stub("react", "18.0.0"),
            // Multi-source-same-coords case: two graph keys for the
            // same coords.
            verify_entry_stub("typescript", "5.0.0"),
            verify_entry_stub("typescript", "5.0.0"),
            verify_entry_stub("typescript", "5.0.0"),
        ];
        let (unique, duplicated) = compute_verify_dedup_counts(&entries);
        assert_eq!(unique, 3, "lodash + react + typescript = 3 unique coords");
        assert_eq!(
            duplicated, 3,
            "1 dup of lodash + 2 extra typescript copies = 3 duplicated entries"
        );
    }

    /// `lpm store clean` wipes every supported store generation.
    #[test]
    fn store_clean_wipes_all_store_generations() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path());

        // Seed every store generation with byte content.
        let v1 = root.store_v1();
        std::fs::create_dir_all(&v1).unwrap();
        std::fs::write(v1.join("v1-seed.bin"), b"v1-data").unwrap();

        let v2 = root.store_root().join("v2");
        std::fs::create_dir_all(&v2).unwrap();
        std::fs::write(v2.join("v2-seed.bin"), b"v2-data").unwrap();
        let v3 = root.store_root().join("v3");
        std::fs::create_dir_all(&v3).unwrap();
        std::fs::write(v3.join("v3-seed.bin"), b"v3-data").unwrap();

        // Sanity — both exist before run_clean.
        assert!(v1.exists() && v2.exists() && v3.exists());

        run_clean(&root, true).unwrap();

        assert!(!v1.exists(), "v1 store directory must be wiped");
        assert!(
            !v2.exists(),
            "v2 store directory MUST be wiped — pre-fix this was the silent gap"
        );
        assert!(!v3.exists(), "v3 store directory must be wiped");
    }

    /// Empty-store branch handles the case where no generation
    /// has any state on disk (fresh install, or a prior `clean` was
    /// already run). Must succeed silently.
    #[test]
    fn store_clean_is_a_noop_when_every_generation_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path());
        // No version directory exists; `run_clean` must not error.
        run_clean(&root, true).expect("empty store must not error");
    }

    /// Mixed: only v2 exists. A v1-only early return
    /// would have hit the empty-store branch and printed "already
    /// empty" while leaving v2 intact. Post-fix: v2 gets wiped.
    #[test]
    fn store_clean_wipes_v2_when_v1_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path());
        let v2 = root.store_root().join("v2");
        std::fs::create_dir_all(&v2).unwrap();
        std::fs::write(v2.join("seed.bin"), b"v2-data").unwrap();
        assert!(v2.exists());

        run_clean(&root, true).unwrap();
        assert!(!v2.exists(), "v2 must be wiped even when v1 is absent");
    }

    #[test]
    fn store_clean_json_retains_legacy_path_alias() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path());
        let v1 = root.store_v1();
        let v2 = root.store_root().join("v2");

        let v3 = root.store_root().join("v3");
        let payload = clean_json_payload(&v1, &v2, &v3, 5, 7, 11);
        assert_eq!(
            payload["path"].as_str(),
            Some(v1.to_string_lossy().as_ref())
        );
        assert_eq!(
            payload["v1_path"].as_str(),
            Some(v1.to_string_lossy().as_ref())
        );
        assert_eq!(
            payload["v2_path"].as_str(),
            Some(v2.to_string_lossy().as_ref())
        );
        assert_eq!(
            payload["v3_path"].as_str(),
            Some(v3.to_string_lossy().as_ref())
        );
        assert_eq!(payload["removed_bytes"].as_u64(), Some(23));
    }

    /// Versions matter: same name across two versions counts as TWO
    /// unique coords, never collapsed. Defense-in-depth against an
    /// accidental name-only dedupe ever sneaking into the helper.
    #[test]
    fn f4_compute_verify_dedup_counts_distinguishes_versions() {
        let entries = vec![
            verify_entry_stub("react", "17.0.0"),
            verify_entry_stub("react", "18.0.0"),
            verify_entry_stub("react", "19.0.0"),
        ];
        let (unique, duplicated) = compute_verify_dedup_counts(&entries);
        assert_eq!(unique, 3);
        assert_eq!(duplicated, 0);
    }

    #[test]
    fn verify_pool_thread_budgets_and_fallback_stay_bounded() {
        assert_eq!(stage_one_verify_threads(0), 1);
        assert_eq!(stage_one_verify_threads(1), 1);
        assert!(stage_one_verify_threads(10_000) <= MAX_STAGE_ONE_VERIFY_THREADS);
        assert_eq!(deep_security_verify_threads(0), 1);
        assert_eq!(deep_security_verify_threads(1), 1);
        assert!(deep_security_verify_threads(10_000) <= MAX_DEEP_SECURITY_VERIFY_THREADS);

        let single = run_bounded_verify_pool(
            1,
            "lpm-test-single",
            vec![1usize, 2, 3],
            |_| unreachable!("single-thread budget must take sequential path"),
            |items| items.into_iter().map(|n| n * 2).collect::<Vec<_>>(),
        );
        assert_eq!(single, vec![2, 4, 6]);

        let parallel = run_bounded_verify_pool(
            2,
            "lpm-test-parallel",
            vec![1usize, 2, 3, 4],
            |items| {
                use rayon::prelude::*;
                items.into_par_iter().map(|n| n * 3).collect::<Vec<_>>()
            },
            |items| items.into_iter().map(|n| n * 3).collect::<Vec<_>>(),
        );
        assert_eq!(parallel, vec![3, 6, 9, 12]);
    }

    #[test]
    fn package_identity_manifest_parses_object_and_rejects_non_object_or_non_string_fields() {
        let valid = serde_json::from_str::<PackageIdentityParseResult>(
            r#"{"name":"pkg","version":"1.2.3","scripts":{"postinstall":"x"},"nested":{"a":[1,2,3]}}"#,
        )
        .unwrap();
        assert!(matches!(
            valid,
            PackageIdentityParseResult::Object(PackageIdentityManifest {
                name: Some(Some(ref n)),
                version: Some(Some(ref v)),
            }) if n == "pkg" && v == "1.2.3"
        ));

        let non_string = serde_json::from_str::<PackageIdentityParseResult>(
            r#"{"name":123,"version":["1.0.0"]}"#,
        )
        .unwrap();
        assert!(matches!(
            non_string,
            PackageIdentityParseResult::Object(PackageIdentityManifest {
                name: Some(None),
                version: Some(None),
            })
        ));

        let array_root =
            serde_json::from_str::<PackageIdentityParseResult>(r#"["not","an","object"]"#).unwrap();
        assert!(matches!(array_root, PackageIdentityParseResult::NonObject));

        assert!(
            serde_json::from_str::<PackageIdentityParseResult>(r#"{"name":"a", bad}"#).is_err()
        );
    }

    fn test_tarball_with_index(name: &str, version: &str) -> Vec<u8> {
        use std::io::Write;

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let pkg_json = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
            for (entry_path, content) in [
                ("package/package.json", pkg_json.as_bytes()),
                ("package/index.js", b"module.exports = 'original';\n"),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, entry_path, content)
                    .unwrap();
            }
            builder.finish().unwrap();
        }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&tar_data).unwrap();
        encoder.finish().unwrap()
    }

    fn seed_self_adopted_v2_entry(
        lpm_root: &LpmRoot,
        name: &str,
        version: &str,
        link_key: &str,
        digest_hex: &str,
    ) -> (String, String, std::path::PathBuf, std::path::PathBuf) {
        use lpm_store::v2::link_meta::LinkMeta;

        let store_v2 = lpm_store::v2::Store::from_lpm_root_with_object_integrity_policy(
            lpm_root,
            lpm_store::v2::ObjectIntegrityPolicy::Tree,
        );
        let tarball = test_tarball_with_index(name, version);
        let sri = lpm_store::compute_sri_hash(&tarball);
        let object_path = store_v2.paths().relative_object_path(&sri).unwrap();
        let segment = object_path.strip_prefix("objects/").unwrap().to_string();
        let object_dir = store_v2.paths().objects_root().join(&segment);
        store_v2.extract_object(&sri, &tarball).unwrap();

        let link_dir = store_v2.paths().links_root().join(link_key);
        let pkg_dir = link_dir.join("node_modules").join(name);
        std::fs::create_dir_all(pkg_dir.parent().unwrap()).unwrap();
        std::fs::rename(&object_dir, &pkg_dir).unwrap();

        let rel_pkg_dir = format!("links/{link_key}/node_modules/{name}");
        let record_path = store_v2
            .paths()
            .objects_root()
            .join(".lpm-object-meta")
            .join(format!("{segment}.json"));
        let mut record_json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&record_path).unwrap()).unwrap();
        record_json["adopted_link_pkg_dir"] = serde_json::json!(rel_pkg_dir);
        record_json["adopted_link_graph_key_digest"] = serde_json::json!(digest_hex);
        std::fs::write(&record_path, serde_json::to_vec(&record_json).unwrap()).unwrap();

        let now = lpm_common::Timestamp::now();
        let meta: LinkMeta = serde_json::from_value(serde_json::json!({
            "schema": 1,
            "graph_key": link_key,
            "graph_key_digest_hex": digest_hex,
            "name": name,
            "version": version,
            "source_sri": sri,
            "object_path": object_path,
            "deps": [],
            "platform": { "os": "darwin", "cpu": "arm64", "libc": null },
            "created_at": now,
            "last_referenced_at": now,
        }))
        .unwrap();
        meta.write_to(&link_dir).unwrap();

        (sri, segment, link_dir, pkg_dir)
    }

    #[test]
    fn store_verify_deep_detects_same_size_same_mtime_tampering_in_self_adopted_object() {
        let tmp = tempfile::tempdir().unwrap();
        let lpm_root = LpmRoot::from_dir(tmp.path());
        let store = PackageStore::from_root(&lpm_root);
        let digest_hex = "a".repeat(64);
        let link_key = "adopted-pkg@1.0.0+aaaaaaaaaaaaaaaa";
        let (sri, segment, link_dir, pkg_dir) =
            seed_self_adopted_v2_entry(&lpm_root, "adopted-pkg", "1.0.0", link_key, &digest_hex);

        // Untampered self-adopted object passes both link check and content-rehashed deep verify.
        let store_v2 = lpm_store::v2::Store::from_lpm_root(&lpm_root);
        assert_eq!(
            store_v2
                .link_entry_files(&link_dir, "adopted-pkg", &sri)
                .unwrap(),
            Some(lpm_store::v2::LinkEntryFiles::Kept)
        );
        let clean = store_v2.verify_adopted_object_deep(&segment).unwrap();
        assert!(clean.content_rehashed);
        assert!(clean.issue.is_none());
        run_verify(&lpm_root, &store, true, false, true)
            .expect("untampered self-adopted object must pass deep verify");

        let index_path = pkg_dir.join("index.js");
        let original = std::fs::read(&index_path).unwrap();
        let orig_mtime = std::fs::metadata(&index_path).unwrap().modified().unwrap();
        let mut tampered = vec![b'X'; original.len()];
        if tampered == original {
            tampered[0] = b'Y';
        }
        std::fs::write(&index_path, &tampered).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&index_path)
            .unwrap()
            .set_modified(orig_mtime)
            .unwrap();

        let tampered_outcome = store_v2.verify_adopted_object_deep(&segment).unwrap();
        assert!(tampered_outcome.content_rehashed);
        assert!(
            tampered_outcome
                .issue
                .as_deref()
                .is_some_and(|issue| issue.contains("differ from recorded tree digest")),
            "verify_adopted_object_deep must re-hash file bytes and catch tampering: {tampered_outcome:?}"
        );

        let err = run_verify(&lpm_root, &store, true, false, true).expect_err(
            "store verify --deep must catch same-size/same-mtime tampering in self-adopted objects",
        );
        assert!(matches!(err, LpmError::ExitCode(1)));
    }

    #[test]
    fn store_verify_deep_detects_redirected_link_sidecar_for_self_adopted_object() {
        use lpm_store::v2::link_meta::LinkMeta;

        let tmp = tempfile::tempdir().unwrap();
        let lpm_root = LpmRoot::from_dir(tmp.path());
        let store = PackageStore::from_root(&lpm_root);
        let store_v2 = lpm_store::v2::Store::from_lpm_root(&lpm_root);

        let digest_hex = "b".repeat(64);
        let link_key = "redir-pkg@1.0.0+bbbbbbbbbbbbbbbb";
        let (_sri_a, _seg_a, link_dir, _pkg_dir) =
            seed_self_adopted_v2_entry(&lpm_root, "redir-pkg", "1.0.0", link_key, &digest_hex);

        // Extract a second valid object whose tree bytes match `redir-pkg@1.0.0`
        // under a different `source_sri`, then redirect the link sidecar to it.
        let alt_sri = lpm_store::compute_sri_hash(b"alternate-valid-object-sri");
        let alt_object_path = store_v2.paths().relative_object_path(&alt_sri).unwrap();
        store_v2
            .extract_object(&alt_sri, &test_tarball_with_index("redir-pkg", "1.0.0"))
            .unwrap();

        let now = lpm_common::Timestamp::now();
        let redirected_meta: LinkMeta = serde_json::from_value(serde_json::json!({
            "schema": 1,
            "graph_key": link_key,
            "graph_key_digest_hex": digest_hex,
            "name": "redir-pkg",
            "version": "1.0.0",
            "source_sri": alt_sri,
            "object_path": alt_object_path,
            "deps": [],
            "platform": { "os": "darwin", "cpu": "arm64", "libc": null },
            "created_at": now,
            "last_referenced_at": now,
        }))
        .unwrap();
        redirected_meta.write_to(&link_dir).unwrap();

        let err = run_verify(&lpm_root, &store, true, false, true)
            .expect_err("store verify --deep must fail when an adopted link sidecar is redirected to another source_sri");
        assert!(matches!(err, LpmError::ExitCode(1)));
    }

    fn seed_project_local_v2_install(
        lpm_root: &LpmRoot,
        project_dir: &std::path::Path,
        name: &str,
        version: &str,
    ) -> (String, std::path::PathBuf, std::path::PathBuf) {
        use lpm_store::v2::link_meta::LinkMeta;

        let store_v2 = lpm_store::v2::Store::from_lpm_root(lpm_root);
        let tarball = test_tarball_with_index(name, version);
        let sri = lpm_store::compute_sri_hash(&tarball);
        let object_path = store_v2.paths().relative_object_path(&sri).unwrap();
        let object_dir = store_v2.paths().object_dir(&sri).unwrap();
        store_v2.extract_object(&sri, &tarball).unwrap();

        let link_key = format!("{name}@{version}+1111111111111111");
        let local_lpm = project_dir.join("node_modules").join(".lpm");
        let link_dir = local_lpm.join(&link_key);
        let pkg_dir = link_dir.join("node_modules").join(name);
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::copy(
            object_dir.join("package.json"),
            pkg_dir.join("package.json"),
        )
        .unwrap();
        std::fs::copy(object_dir.join("index.js"), pkg_dir.join("index.js")).unwrap();

        let now = lpm_common::Timestamp::now();
        let meta: LinkMeta = serde_json::from_value(serde_json::json!({
            "schema": 1,
            "graph_key": link_key,
            "graph_key_digest_hex":
                "1111111111111111111111111111111111111111111111111111111111111111",
            "name": name,
            "version": version,
            "source_sri": sri,
            "object_path": object_path,
            "deps": [],
            "platform": { "os": "darwin", "cpu": "arm64", "libc": null },
            "created_at": now,
            "last_referenced_at": now,
        }))
        .unwrap();
        meta.write_to(&link_dir).unwrap();
        let mut reg = lpm_common::known_projects::Registry::new();
        reg.projects.push(lpm_common::known_projects::Entry {
            path: project_dir.canonicalize().unwrap(),
            last_seen: lpm_common::Timestamp::now(),
        });
        lpm_common::known_projects::write(&lpm_root.known_projects(), &reg).unwrap();

        (sri, object_dir, pkg_dir)
    }

    #[test]
    fn fast_verify_checks_project_local_layout_and_catches_emptied_objects_and_missing_meta() {
        let tmp = tempfile::tempdir().unwrap();
        let lpm_root = LpmRoot::from_dir(tmp.path().join("home"));
        let project_dir = tmp.path().join("proj");
        std::fs::create_dir_all(&project_dir).unwrap();
        let store = PackageStore::from_root(&lpm_root);

        let (_sri, object_dir, _pkg_dir) =
            seed_project_local_v2_install(&lpm_root, &project_dir, "local-pkg", "1.0.0");

        // Healthy project-local install passes fast verify.
        run_verify(&lpm_root, &store, false, false, true)
            .expect("healthy project-local install must pass fast verify");

        // Emptying the global v2 object dir must fail fast verify.
        std::fs::remove_file(object_dir.join("package.json")).unwrap();
        std::fs::remove_file(object_dir.join("index.js")).unwrap();
        let err = run_verify(&lpm_root, &store, false, false, true)
            .expect_err("fast verify must detect emptied v2 object directory");
        assert!(matches!(err, LpmError::ExitCode(1)), "got: {err:?}");

        // Restore files, then corrupt `.lpm-object-meta/<hash>.json` -> must fail fast verify.
        std::fs::write(
            object_dir.join("package.json"),
            r#"{"name":"local-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            object_dir.join("index.js"),
            b"module.exports = 'original';\n",
        )
        .unwrap();
        let seg = object_dir.file_name().unwrap().to_str().unwrap();
        let meta_path = lpm_root
            .store_root()
            .join("v2/objects/.lpm-object-meta")
            .join(format!("{seg}.json"));
        std::fs::write(&meta_path, b"{not json").unwrap();
        let err2 = run_verify(&lpm_root, &store, false, false, true)
            .expect_err("fast verify must detect malformed object metadata record");
        assert!(matches!(err2, LpmError::ExitCode(1)), "got: {err2:?}");

        // Removing the metadata record completely must also fail fast verify.
        std::fs::remove_file(&meta_path).unwrap();
        let err3 = run_verify(&lpm_root, &store, false, false, true)
            .expect_err("fast verify must detect missing object metadata record");
        assert!(matches!(err3, LpmError::ExitCode(1)), "got: {err3:?}");
    }

    #[test]
    fn store_verify_passes_for_intact_project_local_install_after_store_clean() {
        let tmp = tempfile::tempdir().unwrap();
        let lpm_root = LpmRoot::from_dir(tmp.path().join("home"));
        let project_dir = tmp.path().join("proj");
        std::fs::create_dir_all(&project_dir).unwrap();
        let store = PackageStore::from_root(&lpm_root);

        let (_sri, _object_dir, pkg_dir) =
            seed_project_local_v2_install(&lpm_root, &project_dir, "clean-pkg", "1.0.0");

        run_clean(&lpm_root, true).unwrap();
        assert!(!lpm_root.store_root().join("v2").exists());

        // Intact project-local install must NOT be flagged as corrupted after store clean.
        run_verify(&lpm_root, &store, false, false, true).expect(
            "fast verify must treat intact project-local entries after store clean as clean",
        );
        run_verify(&lpm_root, &store, true, false, true).expect(
            "deep verify must treat intact project-local entries after store clean as clean",
        );

        // Deleting package.json from the self-contained project-local install must still fail.
        std::fs::remove_file(pkg_dir.join("package.json")).unwrap();
        let err = run_verify(&lpm_root, &store, true, false, true)
            .expect_err("broken project-local install must still fail verify after store clean");
        assert!(matches!(err, LpmError::ExitCode(1)), "got: {err:?}");
    }

    #[test]
    fn store_verify_fix_refuses_to_write_security_cache_for_tampered_v2_object() {
        let tmp = tempfile::tempdir().unwrap();
        let lpm_root = LpmRoot::from_dir(tmp.path().join("home"));
        let project_dir = tmp.path().join("proj");
        std::fs::create_dir_all(&project_dir).unwrap();
        let store = PackageStore::from_root(&lpm_root);

        let (_sri, object_dir, _pkg_dir) =
            seed_project_local_v2_install(&lpm_root, &project_dir, "tamper-fix", "1.0.0");

        // Remove any pre-existing security cache, then tamper with the v2 store object.
        let sec_cache = object_dir.join(".lpm-security.json");
        let _ = std::fs::remove_file(&sec_cache);
        let mut content = std::fs::read_to_string(object_dir.join("index.js")).unwrap();
        content.push_str("\neval('tampered');\n");
        std::fs::write(object_dir.join("index.js"), content).unwrap();

        let err = run_verify(&lpm_root, &store, true, true, true)
            .expect_err("store verify --fix must fail on tampered v2 object");
        assert!(matches!(err, LpmError::ExitCode(1)), "got: {err:?}");
        assert!(
            !sec_cache.exists(),
            "store verify --fix must never write .lpm-security.json for a tampered v2 store object"
        );
    }

    #[test]
    fn store_clean_sweeps_leftover_clean_retirements_and_leaves_no_tmp_clean_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let lpm_root = LpmRoot::from_dir(tmp.path());
        let store_root = lpm_root.store_root();
        let leftover = store_root.join(".tmp.clean.99999.0123456789abcdef");
        std::fs::create_dir_all(&leftover).unwrap();
        std::fs::write(leftover.join("stale.bin"), b"stale").unwrap();

        run_clean(&lpm_root, true).unwrap();
        assert!(
            !leftover.exists(),
            "store clean must sweep leftover .tmp.clean.* directories"
        );
    }
}
