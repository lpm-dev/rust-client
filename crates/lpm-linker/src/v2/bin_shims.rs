use std::collections::HashSet;
#[cfg(unix)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::LpmError;
use lpm_store::v2::Store;

use super::V2Target;
use super::compat_island::CompatibilityLinks;
use super::keymap::KeyMap;
#[cfg(windows)]
use super::reconcile::root_link_names;
use super::reconcile::{ensure_real_dir, is_direct, remove_node_modules_entry};
use crate::validate_bin_name;
use crate::validation::{validate_bin_target, validate_bin_target_confined};

struct BinLinkSpec {
    cmd_name: String,
    /// The bin script. On Windows a project shim reaches it through the
    /// project's own link to the package, so the `.cmd` names it relative
    /// to the project however far away the store is.
    target: PathBuf,
    needs_project_node_path: bool,
    #[cfg(unix)]
    unix_invocation: UnixBinInvocation,
}

#[cfg(unix)]
struct UnixShebangInvocation {
    interpreter: String,
    arg: Option<String>,
}

#[cfg(unix)]
enum UnixBinInvocation {
    Direct,
    Shebang(UnixShebangInvocation),
}

fn clear_bin_dir(project_dir: &Path) -> Result<(), LpmError> {
    let bin_dir = project_dir.join("node_modules").join(".bin");
    if bin_dir.symlink_metadata().is_err() {
        return Ok(());
    }
    if is_real_dir(&bin_dir)? && !recorded_member_shims(&bin_dir).is_empty() {
        return reconcile_bin_dir(&bin_dir, &HashSet::new());
    }
    remove_node_modules_entry(&bin_dir, "stale bin directory")
}

/// The workspace member shims in `bin_dir` that the project's record still
/// owns. The dependency pass leaves them to [`link_workspace_member_bins`],
/// which updates them in place, so a relink never takes away a shim a hook
/// running meanwhile may call.
fn recorded_member_shims(bin_dir: &Path) -> HashSet<String> {
    let Some(project_node_modules) = bin_dir.parent() else {
        return HashSet::new();
    };
    if !is_real_dir(bin_dir).unwrap_or(false) {
        return HashSet::new();
    }
    let state_dir = project_node_modules.join(".lpm");
    if !is_real_dir(&state_dir).unwrap_or(false) {
        return HashSet::new();
    }
    read_member_bins_record(&state_dir.join(WORKSPACE_MEMBER_BINS_RECORD))
        .into_iter()
        .filter(|(slot, recorded)| {
            shim_fingerprint(&bin_dir.join(slot)).as_deref() == Some(recorded.as_str())
        })
        .map(|(slot, _)| slot)
        .collect()
}

fn ensure_bin_dir(bin_dir: &Path) -> Result<bool, LpmError> {
    match bin_dir.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata) => {
            return Ok(false);
        }
        Ok(_) => {
            remove_node_modules_entry(bin_dir, "stale bin directory")?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(LpmError::Store(format!(
                "virtual-store linker: failed to inspect .bin directory at {}: {error}",
                bin_dir.display()
            )));
        }
    }

    match std::fs::create_dir(bin_dir) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure_real_dir(bin_dir, "project .bin directory")?;
            Ok(false)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(bin_dir).map_err(|e| {
                LpmError::Store(format!(
                    "virtual-store linker: failed to create .bin/ at {}: {e}",
                    bin_dir.display()
                ))
            })?;
            ensure_real_dir(bin_dir, "project .bin directory")?;
            Ok(false)
        }
        Err(error) => Err(LpmError::Store(format!(
            "virtual-store linker: failed to create .bin/ at {}: {error}",
            bin_dir.display()
        ))),
    }
}

fn reconcile_bin_dir(bin_dir: &Path, desired: &HashSet<String>) -> Result<(), LpmError> {
    let entries = match std::fs::read_dir(bin_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(LpmError::Store(format!(
                "virtual-store linker: failed to read .bin directory at {}: {error}",
                bin_dir.display()
            )));
        }
    };

    let member_shims = recorded_member_shims(bin_dir);
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !desired.contains(&name) && !member_shims.contains(&name) {
            remove_node_modules_entry(&entry.path(), "stale bin shim")?;
        }
    }
    Ok(())
}

/// `.bin/` shim creation for the v2 layout. Walks each direct dep's
/// `package.json` from inside the link entry's package dir
/// (`<store>/links/<graph-key>/node_modules/<name>/package.json`)
/// and emits a project `.bin/<cmd>` shim pointing at the bin script in
/// the link entry. Unix uses symlinks for already-executable targets
/// and wrapper scripts for non-executable shebang targets.
///
/// Only DIRECT deps get bin shims (matches npm/v1 semantics). Bin
/// shims for transitive deps are unreachable from project scripts
/// without an explicit `npx`/`require.resolve` round-trip, and
/// hoisted-mode v1 only emits direct-dep shims either.
#[allow(clippy::too_many_arguments)]
pub(super) fn create_bin_links_v2(
    project_dir: &Path,
    virtual_store_root: &Path,
    targets: &[Arc<V2Target>],
    store: &Store,
    key_map: &KeyMap,
    compatibility_links: &CompatibilityLinks,
    hidden_node_path: Option<&Path>,
    observed_no_bin: Option<&HashSet<String>>,
    use_cached_manifest_hints: bool,
) -> Result<Vec<String>, LpmError> {
    let bin_dir = project_dir.join("node_modules").join(".bin");
    let project_node_modules = project_dir.join("node_modules");

    // Scratch `PathBuf`s reused across iterations: the per-iteration
    // paths build into reusable buffers rather than allocating fresh
    // each loop turn (~4×N PathBuf allocations saved for an install
    // with N direct deps × ~2 bin entries each).
    let mut pkg_json_path = PathBuf::with_capacity(256);
    let mut bin_target = PathBuf::with_capacity(256);
    let mut specs = Vec::with_capacity(targets.len());
    let has_hoisted_transitives = targets
        .iter()
        .any(|v2t| !v2t.target.is_direct && is_direct(&v2t.target));
    let mut claimed_direct_cmds: HashSet<String> = HashSet::new();

    // True direct dependencies (`target.is_direct`) claim `.bin/<cmd>` names first so
    // publicly-hoisted transitives (`publicHoistPattern` / `shamefullyHoist`) can never
    // overwrite or hijack a direct dependency's binary shim.
    let passes: &[bool] = if has_hoisted_transitives {
        &[true, false]
    } else {
        &[true]
    };
    for &direct_pass in passes {
        for v2t in targets {
            if !is_direct(&v2t.target) || (v2t.target.is_direct != direct_pass) {
                continue;
            }
            let key = match key_map.get_for(v2t) {
                Some(k) => k,
                None => continue,
            };
            let _ = compatibility_links;
            let _ = store;
            if use_cached_manifest_hints
                && v2t.target.patch_fingerprint.is_none()
                && v2t.target.materialization == crate::Materialization::CasBacked
                && (observed_no_bin.is_some_and(|set| set.contains(key.dir_name()))
                    || (v2t.known_no_lifecycle_scripts()
                        && (v2t
                            .verified_object_integrity
                            .as_ref()
                            .and_then(|v| v.has_bin())
                            == Some(false)
                            || v2t.fresh_object.as_ref().and_then(|obj| obj.has_bin())
                                == Some(false))))
            {
                continue;
            }
            let pkg_dir = super::project_store::link_package_dir_in(virtual_store_root, key);
            pkg_json_path.clear();
            pkg_json_path.push(&pkg_dir);
            pkg_json_path.push("package.json");

            // Read once; treat I/O failure as "no bin" (equivalent to the old
            // exists() check but saves one stat(2) syscall per direct dep).
            let content = match lpm_common::read_file_capped(
                &pkg_json_path,
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            ) {
                Ok(c) => c,
                Err(_) => continue,
            };

            if !lpm_workspace::manifest_bytes_may_contain_bin(&content) {
                continue;
            }

            let entries = match lpm_workspace::parse_bin_entries_for_dir(
                &pkg_dir,
                &content,
                &v2t.target.name,
            ) {
                Ok((_, entries)) => entries,
                Err(e) => {
                    tracing::debug!(
                        "virtual-store linker: skipping bin links for {}: failed to parse package.json: {e}",
                        v2t.target.name
                    );
                    continue;
                }
            };
            if entries.is_empty() {
                continue;
            }
            #[cfg(windows)]
            let needs_project_node_path = !v2t.target.dependencies.is_empty()
                || !v2t.target.peers.is_empty()
                || !virtual_store_root.starts_with(&project_node_modules);
            #[cfg(not(windows))]
            let needs_project_node_path = !virtual_store_root.starts_with(&project_node_modules);

            for (cmd_name, bin_rel_path) in entries {
                // Reject bin entries whose key would write outside `.bin/`
                // or shadow path components — same bar as v1's hoisted
                // emitter (lib.rs). Warn-and-skip rather than fail-install
                // so one malformed entry doesn't abort the whole link.
                if let Err(reason) = validate_bin_name(&cmd_name, &v2t.target.name) {
                    tracing::warn!(
                        "virtual-store linker: rejecting bin \"{cmd_name}\" from {}: {reason}",
                        v2t.target.name
                    );
                    continue;
                }
                #[cfg(any(target_os = "macos", target_os = "windows"))]
                let claim_key = has_hoisted_transitives.then(|| cmd_name.to_ascii_lowercase());
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                let claim_key = has_hoisted_transitives.then(|| cmd_name.clone());
                if !direct_pass
                    && let Some(ref key) = claim_key
                    && claimed_direct_cmds.contains(key)
                {
                    continue;
                }

                // Use validate_bin_target as a *guard only* — the canonical
                // return value is discarded. Downstream `pathdiff::diff_paths`
                // expects bin_target and bin_dir in the same canonical
                // (or same non-canonical) form, and v2's bin_dir is built
                // from the raw project_dir. Mixing forms (canonical target,
                // raw bin_dir) produces malformed symlinks on macOS, where
                // `/var/folders/...` and `/private/var/folders/...` share no
                // prefix until both are canonicalised.
                //
                // The guard call still enforces:
                // - rejection of `..` components in script_path
                // - rejection of bin_rel_path whose canonical resolve
                //   escapes the package dir (e.g. via an in-package symlink
                //   pointing outside)
                // - rejection of missing files (canonicalize fails)
                if let Err(reason) = validate_bin_target_confined(&pkg_dir, &bin_rel_path) {
                    tracing::warn!(
                        "virtual-store linker: rejecting bin {cmd_name} from {}: {reason}",
                        v2t.target.name
                    );
                    continue;
                }
                bin_target.clear();
                bin_target.push(&pkg_dir);
                bin_target.push(&bin_rel_path);
                #[cfg(unix)]
                let unix_invocation = match unix_bin_invocation(&bin_target) {
                    Ok(invocation) => invocation,
                    Err(error) => {
                        tracing::warn!(
                            "virtual-store linker: skipping bin {cmd_name} from {}: {error}",
                            v2t.target.name
                        );
                        continue;
                    }
                };
                #[cfg(windows)]
                if !std::fs::metadata(&bin_target).is_ok_and(|meta| meta.is_file()) {
                    tracing::warn!(
                        "virtual-store linker: skipping bin {cmd_name} from {}: bin target {} is not a regular file",
                        v2t.target.name,
                        bin_target.display()
                    );
                    continue;
                }
                #[cfg(windows)]
                let target = match root_link_names(&v2t.target).first() {
                    Some(root_name) => project_node_modules.join(root_name).join(&bin_rel_path),
                    None => bin_target.clone(),
                };
                #[cfg(unix)]
                let target = bin_target.clone();
                if direct_pass && let Some(key) = claim_key {
                    claimed_direct_cmds.insert(key);
                }
                specs.push(BinLinkSpec {
                    cmd_name,
                    target,
                    needs_project_node_path,
                    #[cfg(unix)]
                    unix_invocation,
                });
            }
        }
    }

    if specs.is_empty() {
        clear_bin_dir(project_dir)?;
        return Ok(Vec::new());
    }

    emit_bin_specs(&bin_dir, &project_node_modules, hidden_node_path, specs)
}

/// `.bin/` shim creation for the flat `hoisted` layout.
///
/// Reads each depth-1 package's `package.json` directly from
/// `<project>/node_modules/<slot>/package.json` and emits relative shims
/// pointing directly to `../<slot>/<bin>` (zero `.lpm/` paths). Direct root
/// dependencies (`target.is_direct`) claim `.bin/<cmd>` names before hoisted
/// transitives so a transitive dependency can never shadow a direct dep's bin.
pub(super) fn create_bin_links_flat_hoisted(
    project_dir: &Path,
    top_level_slots: &[(&str, &V2Target)],
) -> Result<Vec<String>, LpmError> {
    let project_node_modules = project_dir.join("node_modules");
    let bin_dir = project_node_modules.join(".bin");

    let mut pkg_json_path = PathBuf::with_capacity(256);
    let mut bin_target = PathBuf::with_capacity(256);
    let mut specs = Vec::with_capacity(top_level_slots.len());
    let mut claimed_cmds: HashSet<String> = HashSet::new();

    // Only direct dependencies expose root `node_modules/.bin/` shims, matching
    // virtual-store and v1 semantics; dependency lifecycle scripts resolve their
    // own declared transitive binaries via `LifecycleTools`.
    for &(slot, v2t) in top_level_slots {
        if !v2t.target.is_direct {
            continue;
        }
        let pkg_dir = project_node_modules.join(slot);
        pkg_json_path.clear();
        pkg_json_path.push(&pkg_dir);
        pkg_json_path.push("package.json");

        let content = match lpm_common::read_file_capped(
            &pkg_json_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok(c) => c,
            Err(_) => continue,
        };
        if !lpm_workspace::manifest_bytes_may_contain_bin(&content) {
            continue;
        }
        let entries = match lpm_workspace::parse_bin_entries_for_dir(
            &pkg_dir,
            &content,
            &v2t.target.name,
        ) {
            Ok((_, entries)) => entries,
            Err(e) => {
                tracing::debug!(
                    "flat hoisted linker: skipping bin links for {}: failed to parse package.json: {e}",
                    v2t.target.name
                );
                continue;
            }
        };
        if entries.is_empty() {
            continue;
        }

        for (cmd_name, bin_rel_path) in entries {
            if let Err(reason) = validate_bin_name(&cmd_name, &v2t.target.name) {
                tracing::warn!(
                    "flat hoisted linker: rejecting bin \"{cmd_name}\" from {}: {reason}",
                    v2t.target.name
                );
                continue;
            }
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            let claim_key = cmd_name.to_ascii_lowercase();
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let claim_key = cmd_name.clone();
            if claimed_cmds.contains(&claim_key) {
                continue;
            }
            if let Err(reason) = validate_bin_target_confined(&pkg_dir, &bin_rel_path) {
                tracing::warn!(
                    "flat hoisted linker: rejecting bin {cmd_name} from {}: {reason}",
                    v2t.target.name
                );
                continue;
            }
            bin_target.clear();
            bin_target.push(&pkg_dir);
            bin_target.push(&bin_rel_path);
            #[cfg(unix)]
            let unix_invocation = match unix_bin_invocation(&bin_target) {
                Ok(invocation) => invocation,
                Err(error) => {
                    tracing::warn!(
                        "flat hoisted linker: skipping bin {cmd_name} from {}: {error}",
                        v2t.target.name
                    );
                    continue;
                }
            };
            #[cfg(windows)]
            if !std::fs::metadata(&bin_target).is_ok_and(|meta| meta.is_file()) {
                tracing::warn!(
                    "flat hoisted linker: skipping bin {cmd_name} from {}: bin target {} is not a regular file",
                    v2t.target.name,
                    bin_target.display()
                );
                continue;
            }
            claimed_cmds.insert(claim_key);
            specs.push(BinLinkSpec {
                cmd_name,
                target: bin_target.clone(),
                needs_project_node_path: false,
                #[cfg(unix)]
                unix_invocation,
            });
        }
    }

    if specs.is_empty() {
        clear_bin_dir(project_dir)?;
        return Ok(Vec::new());
    }

    emit_bin_specs(&bin_dir, &project_node_modules, None, specs)
}

fn emit_bin_specs(
    bin_dir: &Path,
    project_node_modules: &Path,
    hidden_node_path: Option<&Path>,
    specs: Vec<BinLinkSpec>,
) -> Result<Vec<String>, LpmError> {
    let bin_dir_fresh = ensure_bin_dir(bin_dir)?;
    if !bin_dir_fresh {
        let desired: HashSet<String> = specs
            .iter()
            .map(|spec| {
                #[cfg(unix)]
                {
                    spec.cmd_name.clone()
                }
                #[cfg(windows)]
                {
                    format!("{}.cmd", spec.cmd_name)
                }
            })
            .collect();
        reconcile_bin_dir(bin_dir, &desired)?;
    }

    let mut link_path = PathBuf::with_capacity(bin_dir.as_os_str().len() + 64);
    let mut emitted = Vec::with_capacity(specs.len());
    for spec in specs {
        link_path.clear();
        link_path.push(bin_dir);
        link_path.push(&spec.cmd_name);

        #[cfg(unix)]
        let emitted_name = {
            if spec.needs_project_node_path
                || !matches!(spec.unix_invocation, UnixBinInvocation::Direct)
            {
                let project_node_modules =
                    spec.needs_project_node_path.then_some(project_node_modules);
                let wrapper_hidden_node_path = spec
                    .needs_project_node_path
                    .then_some(hidden_node_path)
                    .flatten();
                write_unix_bin_wrapper(
                    &link_path,
                    &spec.target,
                    project_node_modules,
                    wrapper_hidden_node_path,
                    &spec.unix_invocation,
                    bin_dir_fresh,
                )?;
            } else {
                let relative = pathdiff::diff_paths(&spec.target, bin_dir)
                    .unwrap_or_else(|| spec.target.clone());
                let create_direct = if bin_dir_fresh {
                    true
                } else {
                    match std::fs::read_link(&link_path) {
                        Ok(existing) if existing == relative => {
                            emitted.push(spec.cmd_name);
                            continue;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
                        _ => false,
                    }
                };
                if create_direct {
                    match std::os::unix::fs::symlink(&relative, &link_path) {
                        Ok(()) => {
                            emitted.push(spec.cmd_name);
                            continue;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                            if std::fs::read_link(&link_path)
                                .is_ok_and(|existing| existing == relative)
                            {
                                emitted.push(spec.cmd_name);
                                continue;
                            }
                        }
                        Err(e) => {
                            return Err(LpmError::Store(format!(
                                "virtual-store linker: failed to create bin shim {} → {}: {e}",
                                link_path.display(),
                                relative.display()
                            )));
                        }
                    }
                }
                if link_path.symlink_metadata().is_ok() {
                    remove_node_modules_entry(&link_path, "stale bin shim")?;
                }
                std::os::unix::fs::symlink(&relative, &link_path).map_err(|e| {
                    LpmError::Store(format!(
                        "virtual-store linker: failed to create bin shim {} → {}: {e}",
                        link_path.display(),
                        relative.display()
                    ))
                })?;
            }
            spec.cmd_name
        };

        #[cfg(windows)]
        let emitted_name = {
            // Windows: emit a `.cmd` shim that invokes node.exe
            // on the script. Mirrors v1's hoisted/.bin emission.
            // (Junction-style symlinks to script files don't run
            // under cmd.exe; `.cmd` shim is the cross-version
            // path that works on every Windows lpm has shipped
            // on.)
            let node_path = spec.needs_project_node_path.then_some(project_node_modules);
            let shim_hidden_node_path = spec
                .needs_project_node_path
                .then_some(hidden_node_path)
                .flatten();
            let cmd_content = match crate::platform::windows_cmd_shim_with_hidden(
                bin_dir,
                &spec.target,
                node_path,
                shim_hidden_node_path,
            ) {
                Ok(content) => content,
                Err(reason) => {
                    tracing::warn!(
                        "virtual-store linker: skipping .cmd shim for {}: {reason}",
                        spec.cmd_name
                    );
                    continue;
                }
            };
            let shim_name = format!("{}.cmd", spec.cmd_name);
            let cmd_path = bin_dir.join(&shim_name);
            let cold_write = if bin_dir_fresh {
                true
            } else {
                match lpm_common::read_file_capped(&cmd_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
                {
                    Ok(existing) if existing == cmd_content.as_bytes() => {
                        emitted.push(shim_name);
                        continue;
                    }
                    Err(lpm_common::BoundedReadError::NotFound { .. }) => true,
                    _ => false,
                }
            };
            if cold_write {
                // Cold write: create exclusively (`create_new`) so a
                // dangling symlink at `cmd_path` cannot be followed into an
                // arbitrary target while avoiding an upfront `lstat`.
                use std::io::Write as _;
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&cmd_path)
                {
                    Ok(mut file) => {
                        file.write_all(cmd_content.as_bytes()).map_err(|e| {
                            LpmError::Store(format!(
                                "virtual-store linker: failed to write .cmd shim at {}: {e}",
                                cmd_path.display()
                            ))
                        })?;
                        emitted.push(shim_name);
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        if lpm_common::read_file_capped(
                            &cmd_path,
                            lpm_common::STATE_FILE_SIZE_CAP_BYTES,
                        )
                        .is_ok_and(|existing| existing == cmd_content.as_bytes())
                        {
                            emitted.push(shim_name);
                            continue;
                        }
                        if cmd_path.symlink_metadata().is_ok() {
                            remove_node_modules_entry(&cmd_path, "stale .cmd shim")?;
                        }
                    }
                    Err(e) => {
                        return Err(LpmError::Store(format!(
                            "virtual-store linker: failed to write .cmd shim at {}: {e}",
                            cmd_path.display()
                        )));
                    }
                }
            } else if cmd_path.symlink_metadata().is_ok() {
                remove_node_modules_entry(&cmd_path, "stale .cmd shim")?;
            }
            std::fs::write(&cmd_path, cmd_content).map_err(|e| {
                LpmError::Store(format!(
                    "virtual-store linker: failed to write .cmd shim at {}: {e}",
                    cmd_path.display()
                ))
            })?;
            shim_name
        };
        emitted.push(emitted_name);
    }
    emitted.sort_unstable();
    emitted.dedup();
    Ok(emitted)
}

/// A workspace member a project links, by the name it links it under and
/// the folder its link names.
pub struct WorkspaceMemberBinSource<'a> {
    pub link_name: &'a str,
    pub folder: &'a Path,
}

/// The record of the member shims [`link_workspace_member_bins`] wrote, in
/// `node_modules/.lpm`: beside the shims, outside `.bin`, which the linker
/// reconciles to its own.
const WORKSPACE_MEMBER_BINS_RECORD: &str = ".workspace-member-bins";

/// The record, beside [`WORKSPACE_MEMBER_BINS_RECORD`], of the member bins
/// left out because the member hadn't built their scripts yet: one script
/// per line, as a path from `node_modules` through the project's link to the
/// member, then each member the project links, by that link, after a tab,
/// so their shims can be linked again from the record alone
/// ([`relink_workspace_member_bins_from_record`]). Present only while some
/// bin is left out, so a project without any pays one failed open to check
/// (see [`workspace_member_bins_ready`]).
const UNBUILT_MEMBER_BINS_RECORD: &str = ".workspace-member-bins-unbuilt";
pub(super) const WORKSPACE_MEMBER_LINKS_RECORD: &str = ".workspace-member-links";

/// Whether the member bins a project's last linking left out because their
/// scripts weren't built still have none. `false` once a member has built
/// one, so an install that is otherwise up to date links the project's
/// member bins again.
pub fn workspace_member_bins_ready(project_dir: &Path) -> bool {
    let mut path = unbuilt_member_bins_record_path(project_dir);
    let Some(content) = read_unbuilt_member_bins_record(&mut path) else {
        return true;
    };
    path.pop();
    path.pop();
    let node_modules = path;
    let mut script = PathBuf::with_capacity(node_modules.as_os_str().len() + 64);
    content
        .lines()
        .filter(|line| is_recorded_script_path(line))
        .all(|line| {
            script.clone_from(&node_modules);
            script.push(line);
            std::fs::metadata(&script).is_err()
        })
}

/// Whether a project's last linking left a member bin out, which a caller
/// that remembers projects as up to date notes beside them, to check
/// [`workspace_member_bins_ready`] only for those. One `lstat`.
pub fn workspace_member_bins_recorded(project_dir: &Path) -> bool {
    std::fs::symlink_metadata(unbuilt_member_bins_record_path(project_dir)).is_ok()
}

/// Verify that every workspace-member `.bin` shim recorded in
/// `node_modules/.lpm/.workspace-member-bins` still exists inside a real
/// `node_modules/.bin` directory and matches its recorded fingerprint
/// without following symlink targets (so a temporarily cleaned `dist/` in a
/// linked workspace member keeps its shim intact).
///
/// Returns `true` when no `.workspace-member-bins` record exists (single
/// `lstat`). Fails closed if the record is a symlink/non-regular file, is
/// unreadable/malformed, `node_modules/.bin` is not a real directory, or any
/// recorded shim is missing, replaced with a directory, or modified.
pub fn workspace_member_bin_shims_intact(project_dir: &Path) -> bool {
    let nm = project_dir.join("node_modules");
    let state_dir = nm.join(".lpm");
    let record_path = state_dir.join(WORKSPACE_MEMBER_BINS_RECORD);
    let meta = match std::fs::symlink_metadata(&record_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    if !meta.is_file() || lpm_common::is_symlink_or_junction(&meta) {
        return false;
    }
    if !is_real_dir(&state_dir).unwrap_or(false) {
        return false;
    }
    let Ok(content) = lpm_common::read_text_file_capped_nofollow(
        &record_path,
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    ) else {
        return false;
    };
    let mut entries = Vec::new();
    for line in content.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((slot, fingerprint)) = line.split_once('\t') else {
            return false;
        };
        if !(fingerprint.starts_with("link:") || fingerprint.starts_with("file:"))
            || !super::project_store::is_safe_bin_shim_filename(slot)
            || crate::validate_bin_name(slot.trim_end_matches(".cmd"), slot).is_err()
        {
            return false;
        }
        entries.push((slot, fingerprint));
    }
    if entries.is_empty() {
        return true;
    }
    let bin_dir = nm.join(".bin");
    if !is_real_dir(&bin_dir).unwrap_or(false) {
        return false;
    }
    entries
        .into_iter()
        .all(|(slot, recorded)| shim_fingerprint(&bin_dir.join(slot)).as_deref() == Some(recorded))
}

/// Links a project's member bins again from its record of those left out,
/// when a member has built one since ([`workspace_member_bins_ready`]): for
/// an install that left the project as it was, such as a recursive
/// install's root, whose shims wait for the scripted members it links, when
/// nothing else about it changed. The members are those the record names,
/// each read through the project's link. Returns the member shims in place;
/// `0` when there is nothing to do.
pub fn relink_workspace_member_bins_from_record(
    project_dir: &Path,
    missing: MissingBinTarget,
) -> Result<usize, LpmError> {
    if workspace_member_bins_ready(project_dir) {
        return Ok(0);
    }
    let mut path = unbuilt_member_bins_record_path(project_dir);
    let Some(content) = read_unbuilt_member_bins_record(&mut path) else {
        return Ok(0);
    };
    path.pop();
    path.pop();
    let node_modules = path;
    let members: Vec<(&str, PathBuf)> = content
        .lines()
        .filter_map(|line| line.strip_prefix('\t'))
        .filter(|link_name| crate::validation::is_safe_node_modules_entry_name(link_name))
        .filter_map(|link_name| {
            let folder = node_modules.join(link_name).canonicalize().ok()?;
            Some((link_name, folder))
        })
        .collect();
    let sources: Vec<WorkspaceMemberBinSource<'_>> = members
        .iter()
        .map(|(link_name, folder)| WorkspaceMemberBinSource { link_name, folder })
        .collect();
    link_workspace_member_bins_with(project_dir, &sources, missing)
}

/// Where a project's record of left-out member bins is, in a path with room
/// for nothing more.
fn unbuilt_member_bins_record_path(project_dir: &Path) -> PathBuf {
    const SUFFIX: usize = "/node_modules/.lpm/".len() + UNBUILT_MEMBER_BINS_RECORD.len();
    let mut path = PathBuf::with_capacity(project_dir.as_os_str().len() + SUFFIX);
    path.push(project_dir);
    path.push("node_modules");
    path.push(".lpm");
    path.push(UNBUILT_MEMBER_BINS_RECORD);
    path
}

/// The record at `path`, read without following a link or blocking on a
/// special file, and only from a real state directory. `None` when there is
/// none, which a project without left-out bins pays one failed open for.
/// Leaves `path` naming the record.
fn read_unbuilt_member_bins_record(path: &mut PathBuf) -> Option<String> {
    let file = lpm_common::open_nofollow(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || lpm_common::is_symlink_or_junction(&metadata) {
        return None;
    }
    // Only the project's own state counts, so neither its `node_modules`
    // nor its `.lpm` may lead elsewhere.
    path.pop();
    let state_dir_is_real = is_real_dir(path).unwrap_or(false);
    path.pop();
    let node_modules_is_real = is_real_dir(path).unwrap_or(false);
    path.push(".lpm");
    path.push(UNBUILT_MEMBER_BINS_RECORD);
    if !state_dir_is_real || !node_modules_is_real {
        return None;
    }
    lpm_common::read_text_file_capped_from_open_file(
        file,
        path,
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .ok()
    .map(|(content, _)| content)
}

/// The script `bin_rel_path` of the member linked as `link_name`, as the
/// record holds it: `/`-separated plain names from `node_modules`. `None`
/// for a path that would leave the member, which is never shimmed anyway.
fn recorded_script_path(link_name: &str, bin_rel_path: &str) -> Option<String> {
    let mut script = String::with_capacity(link_name.len() + bin_rel_path.len() + 1);
    for component in Path::new(link_name)
        .components()
        .chain(Path::new(bin_rel_path).components())
    {
        match component {
            std::path::Component::Normal(name) => {
                if !script.is_empty() {
                    script.push('/');
                }
                script.push_str(name.to_str()?);
            }
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    is_recorded_script_path(&script).then_some(script)
}

/// Whether `line` is a script path the record could hold: relative, never
/// leaving `node_modules`, and no member line.
fn is_recorded_script_path(line: &str) -> bool {
    let path = Path::new(line);
    !line.is_empty()
        && !line.contains(['\t', '\n'])
        && path.is_relative()
        && path
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
}

/// Write `node_modules/.bin` shims for the bins of the workspace members a
/// project links. Each reaches its script through the project's own link to
/// the member, by a path relative to the shim, so an edit to the member's
/// script is live and the shims survive moving the workspace.
///
/// A command a dependency's shim already holds keeps it; of two members
/// declaring one command, the one linked under its own name wins, then the
/// one whose link name sorts first. The shims this writes are recorded with
/// their exact form, so a later install replaces or removes only a shim that
/// is still its own: a shim another writer put in the same place since
/// stays, unless it is a link to nothing. Nothing is read or written through
/// a `node_modules/.bin` or `node_modules/.lpm` that isn't a real directory.
/// Returns the number of member shims in place.
pub fn link_workspace_member_bins(
    project_dir: &Path,
    members: &[WorkspaceMemberBinSource<'_>],
) -> Result<usize, LpmError> {
    link_workspace_member_bins_with(project_dir, members, MissingBinTarget::Warn)
}

/// What [`link_workspace_member_bins_with`] does with a member bin whose
/// script doesn't exist yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingBinTarget {
    /// Leave it out and warn.
    Warn,
    /// Leave it out quietly, as any bin that can't be shimmed yet: a later
    /// pass puts it in place once the member has built it, and reports
    /// what still can't be.
    Skip,
}

/// [`link_workspace_member_bins`], with `missing` deciding whether a bin
/// whose script doesn't exist yet is reported.
pub fn link_workspace_member_bins_with(
    project_dir: &Path,
    members: &[WorkspaceMemberBinSource<'_>],
    missing: MissingBinTarget,
) -> Result<usize, LpmError> {
    crate::validation::validate_project_node_modules(project_dir)?;
    let project_node_modules = project_dir.join("node_modules");
    let bin_dir = project_node_modules.join(".bin");
    let mut desired: Vec<MemberShimCandidate> = Vec::new();
    let mut unbuilt = Vec::new();
    for member in members {
        member_shims(
            &project_node_modules,
            &bin_dir,
            member,
            missing,
            &mut desired,
            &mut unbuilt,
        );
    }
    let linked: Vec<&str> = members.iter().map(|member| member.link_name).collect();
    write_member_shims(&project_node_modules, desired, &unbuilt, &linked)
}

/// The member shims a project's linked workspace members call for, kept
/// between passes of [`WorkspaceMemberBinPlan::link`] so that a pass reads
/// again only the members that may have changed since: a project whose
/// members build their bins one after another relinks after each without
/// reading every member's manifest each time.
pub struct WorkspaceMemberBinPlan {
    project_dir: PathBuf,
    members: Vec<PlannedMemberBins>,
}

struct PlannedMemberBins {
    link_name: String,
    folder: PathBuf,
    /// The member's shims as last read; `None` until read.
    shims: Option<Vec<MemberShimCandidate>>,
    /// The scripts that read found not built yet.
    unbuilt: Vec<String>,
    /// Whether that read left a bin out for a reporting pass.
    left_out: bool,
}

impl WorkspaceMemberBinPlan {
    pub fn new(project_dir: &Path, members: &[WorkspaceMemberBinSource<'_>]) -> Self {
        Self {
            project_dir: project_dir.to_path_buf(),
            members: members
                .iter()
                .map(|member| PlannedMemberBins {
                    link_name: member.link_name.to_string(),
                    folder: member.folder.to_path_buf(),
                    shims: None,
                    unbuilt: Vec::new(),
                    left_out: false,
                })
                .collect(),
        }
    }

    /// [`link_workspace_member_bins_with`] for the plan's members, reading
    /// again those never read, those whose folder `reread` picks, and, when
    /// `missing` is [`MissingBinTarget::Warn`], those whose last read left a
    /// bin out. Precedence among members declaring one
    /// command is decided over all of them on every pass.
    pub fn link(
        &mut self,
        missing: MissingBinTarget,
        reread: impl Fn(&Path) -> bool,
    ) -> Result<usize, LpmError> {
        crate::validation::validate_project_node_modules(&self.project_dir)?;
        let project_node_modules = self.project_dir.join("node_modules");
        let bin_dir = project_node_modules.join(".bin");
        let mut wanted = 0;
        for member in &mut self.members {
            let stale = member.shims.is_none()
                || reread(&member.folder)
                || (missing == MissingBinTarget::Warn && member.left_out);
            if stale {
                let mut shims = Vec::new();
                member.unbuilt.clear();
                member.left_out = member_shims(
                    &project_node_modules,
                    &bin_dir,
                    &WorkspaceMemberBinSource {
                        link_name: &member.link_name,
                        folder: &member.folder,
                    },
                    missing,
                    &mut shims,
                    &mut member.unbuilt,
                );
                member.shims = Some(shims);
            }
            wanted += member.shims.as_ref().map_or(0, Vec::len);
        }
        let mut desired = Vec::with_capacity(wanted);
        let mut unbuilt = Vec::new();
        for member in &self.members {
            desired.extend(member.shims.iter().flatten().cloned());
            unbuilt.extend(member.unbuilt.iter().cloned());
        }
        let linked: Vec<&str> = self
            .members
            .iter()
            .map(|member| member.link_name.as_str())
            .collect();
        write_member_shims(&project_node_modules, desired, &unbuilt, &linked)
    }
}

/// Put `desired` in `project_node_modules/.bin`, one shim per command, and
/// remove the shims an earlier pass recorded that it no longer holds.
/// Records the `unbuilt` scripts of the bins left out for now, with the
/// members the project links (`linked`).
fn write_member_shims(
    project_node_modules: &Path,
    desired: Vec<MemberShimCandidate>,
    unbuilt: &[String],
    linked: &[&str],
) -> Result<usize, LpmError> {
    let bin_dir = project_node_modules.join(".bin");
    let state_dir = project_node_modules.join(".lpm");
    let record_path = state_dir.join(WORKSPACE_MEMBER_BINS_RECORD);
    let state_dir_is_real = is_real_dir(&state_dir)?;
    reconcile_workspace_member_links(project_node_modules, &state_dir, state_dir_is_real, linked)?;
    record_unbuilt_member_bins(&state_dir, state_dir_is_real, unbuilt, linked)?;
    let previous = if state_dir_is_real {
        read_member_bins_record(&record_path)
    } else {
        std::collections::HashMap::new()
    };
    let desired = one_shim_per_slot(desired);
    if desired.is_empty() && previous.is_empty() {
        return Ok(0);
    }

    let bin_dir_is_real = if desired.is_empty() {
        is_real_dir(&bin_dir)?
    } else {
        // The record goes beside the shims; a state directory it can't go
        // in stops the run before any shim is written.
        crate::validation::ensure_child_dir(&state_dir, "project state")?;
        ensure_bin_dir(&bin_dir)?;
        true
    };
    let mut owned: Vec<(String, String)> = Vec::with_capacity(desired.len());
    if bin_dir_is_real {
        let wanted: HashSet<&str> = desired.iter().map(|shim| shim.slot.as_str()).collect();
        for (slot, recorded) in &previous {
            if wanted.contains(slot.as_str()) {
                continue;
            }
            let path = bin_dir.join(slot);
            if shim_fingerprint(&path).as_deref() == Some(recorded.as_str()) {
                remove_node_modules_entry(&path, "stale workspace member bin shim")?;
            }
        }
        for MemberShimCandidate { slot, shim, .. } in desired {
            let path = bin_dir.join(&slot);
            let fingerprint = shim.fingerprint();
            match shim_fingerprint(&path) {
                None => {}
                Some(current) if current == fingerprint => {
                    owned.push((slot, fingerprint));
                    continue;
                }
                Some(current)
                    if previous.get(&slot) == Some(&current) || is_link_to_nothing(&path) =>
                {
                    remove_node_modules_entry(&path, "stale workspace member bin shim")?;
                }
                Some(_) => continue,
            }
            shim.write(&path)?;
            owned.push((slot, fingerprint));
        }
    }
    let unchanged = owned.len() == previous.len()
        && owned
            .iter()
            .all(|(slot, fingerprint)| previous.get(slot) == Some(fingerprint));
    if owned.is_empty() {
        if state_dir_is_real && !previous.is_empty() {
            remove_member_bins_record(&record_path)?;
        }
    } else if !unchanged {
        write_member_bins_record(&record_path, &owned)?;
    }
    Ok(owned.len())
}

fn read_workspace_member_links_record(path: &Path) -> std::collections::BTreeMap<String, String> {
    let Ok(content) =
        lpm_common::read_text_file_capped_nofollow(path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
    else {
        return std::collections::BTreeMap::new();
    };
    let mut map = std::collections::BTreeMap::new();
    for line in content.lines() {
        let Some((name, target)) = line.split_once('\t') else {
            continue;
        };
        if crate::validation::is_safe_node_modules_entry_name(name) && !target.is_empty() {
            map.insert(name.to_string(), target.to_string());
        }
    }
    map
}

fn reconcile_workspace_member_links(
    project_node_modules: &Path,
    state_dir: &Path,
    state_dir_is_real: bool,
    linked: &[&str],
) -> Result<(), LpmError> {
    let record_path = state_dir.join(WORKSPACE_MEMBER_LINKS_RECORD);
    let previous = if state_dir_is_real {
        read_workspace_member_links_record(&record_path)
    } else {
        std::collections::BTreeMap::new()
    };

    let mut current = std::collections::BTreeMap::new();
    for &link_name in linked {
        if !crate::validation::is_safe_node_modules_entry_name(link_name)
            || link_name.contains(['\t', '\n', '\r'])
        {
            continue;
        }
        let link_path = project_node_modules.join(link_name);
        if let Ok(raw_target) = std::fs::read_link(&link_path) {
            let target_str = raw_target.to_string_lossy().into_owned();
            if !target_str.is_empty() && !target_str.contains(['\n', '\r']) {
                current.insert(link_name.to_string(), target_str);
            }
        }
    }

    for (old_name, old_target) in &previous {
        if current.contains_key(old_name) {
            continue;
        }
        let link_path = project_node_modules.join(old_name);
        if std::fs::read_link(&link_path)
            .ok()
            .is_some_and(|raw| raw.to_string_lossy() == old_target.as_str())
        {
            remove_node_modules_entry(&link_path, "stale workspace member symlink")?;
            if old_name.starts_with('@')
                && let Some(scope_dir) = link_path.parent()
                && scope_dir != project_node_modules
            {
                let _ = std::fs::remove_dir(scope_dir);
            }
        }
    }

    if current == previous {
        return Ok(());
    }
    if current.is_empty() {
        if state_dir_is_real && !previous.is_empty() {
            remove_member_bins_record(&record_path)?;
        }
        return Ok(());
    }
    let mut content = String::new();
    for (name, target) in &current {
        content.push_str(name);
        content.push('\t');
        content.push_str(target);
        content.push('\n');
    }
    crate::validation::ensure_child_dir(state_dir, "project state")?;
    lpm_common::write_file_atomic(&record_path, content.as_bytes()).map_err(LpmError::Io)
}

/// Keep the record of the `unbuilt` member scripts in `state_dir`, or take
/// it away when there are none.
fn record_unbuilt_member_bins(
    state_dir: &Path,
    state_dir_is_real: bool,
    unbuilt: &[String],
    linked: &[&str],
) -> Result<(), LpmError> {
    let record_path = state_dir.join(UNBUILT_MEMBER_BINS_RECORD);
    if unbuilt.is_empty() {
        return if state_dir_is_real {
            remove_member_bins_record(&record_path)
        } else {
            Ok(())
        };
    }
    let mut scripts: Vec<&str> = unbuilt.iter().map(String::as_str).collect();
    scripts.sort_unstable();
    scripts.dedup();
    let mut members: Vec<&str> = linked
        .iter()
        .copied()
        .filter(|link_name| !link_name.contains(['\t', '\n']))
        .collect();
    members.sort_unstable();
    members.dedup();
    let mut content = String::with_capacity(
        scripts
            .iter()
            .chain(&members)
            .map(|line| line.len() + 2)
            .sum(),
    );
    for script in scripts {
        content.push_str(script);
        content.push('\n');
    }
    for link_name in members {
        content.push('\t');
        content.push_str(link_name);
        content.push('\n');
    }
    if state_dir_is_real
        && lpm_common::read_text_file_capped_nofollow(
            &record_path,
            lpm_common::STATE_FILE_SIZE_CAP_BYTES,
        )
        .is_ok_and(|recorded| recorded == content)
    {
        return Ok(());
    }
    crate::validation::ensure_child_dir(state_dir, "project state")?;
    lpm_common::write_file_atomic(&record_path, content.as_bytes()).map_err(LpmError::Io)
}

/// Whether `path` is a real directory (not a link or junction to one);
/// `false` when nothing is there.
fn is_real_dir(path: &Path) -> Result<bool, LpmError> {
    match path.symlink_metadata() {
        Ok(metadata) => Ok(metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(LpmError::Store(format!(
            "failed to inspect {}: {error}",
            path.display()
        ))),
    }
}

/// Whether `path` is a symbolic link whose target is gone, as a shim of a
/// dependency since removed is.
fn is_link_to_nothing(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
        && matches!(path.metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

/// A member shim for one place in `.bin`, the name its member is linked
/// under, and whether that is the member's own name.
#[derive(Clone)]
struct MemberShimCandidate {
    slot: String,
    shim: MemberShim,
    link_name: String,
    linked_under_own_name: bool,
}

impl MemberShimCandidate {
    /// The order in which candidates for one place win: a member linked
    /// under its own name first, then by the name it is linked under, so the
    /// winner doesn't depend on the order members are given in.
    fn precedence(&self) -> (bool, &str) {
        (!self.linked_under_own_name, &self.link_name)
    }
}

/// `candidates` with one shim per place in `.bin` (see
/// [`MemberShimCandidate::precedence`]).
fn one_shim_per_slot(candidates: Vec<MemberShimCandidate>) -> Vec<MemberShimCandidate> {
    let mut index_by_slot: std::collections::HashMap<String, usize> =
        std::collections::HashMap::with_capacity(candidates.len());
    let mut kept: Vec<MemberShimCandidate> = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        match index_by_slot.get(&candidate.slot) {
            None => {
                index_by_slot.insert(candidate.slot.clone(), kept.len());
                kept.push(candidate);
            }
            Some(&index) => {
                if candidate.precedence() < kept[index].precedence() {
                    kept[index] = candidate;
                }
            }
        }
    }
    kept
}

/// A member shim as it is written: a link to the script, or a file.
#[derive(Clone)]
enum MemberShim {
    #[cfg(unix)]
    Link(PathBuf),
    File(String),
}

impl MemberShim {
    fn fingerprint(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Link(target) => link_fingerprint(target),
            Self::File(content) => file_fingerprint(content.as_bytes()),
        }
    }

    fn write(&self, path: &Path) -> Result<(), LpmError> {
        match self {
            #[cfg(unix)]
            Self::Link(target) => std::os::unix::fs::symlink(target, path).map_err(|e| {
                LpmError::Store(format!(
                    "failed to create workspace member bin shim {} → {}: {e}",
                    path.display(),
                    target.display()
                ))
            }),
            Self::File(content) => {
                std::fs::write(path, content).map_err(|e| {
                    LpmError::Store(format!(
                        "failed to write workspace member bin shim at {}: {e}",
                        path.display()
                    ))
                })?;
                #[cfg(unix)]
                set_unix_bin_shim_executable(path)?;
                Ok(())
            }
        }
    }
}

/// The shims, by their place in `.bin`, for the bins `member` declares.
/// With [`MissingBinTarget::Skip`] nothing is reported: a bin whose script
/// doesn't exist yet, or that can't be shimmed as it stands (a script may
/// still be writing it), is left out for a reporting pass to read again.
/// Returns whether one was. Each script not built yet goes in `unbuilt`, as
/// a path from `node_modules` through the project's link to the member.
fn member_shims(
    project_node_modules: &Path,
    bin_dir: &Path,
    member: &WorkspaceMemberBinSource<'_>,
    missing: MissingBinTarget,
    shims: &mut Vec<MemberShimCandidate>,
    unbuilt: &mut Vec<String>,
) -> bool {
    let mut left_out = false;
    let quiet = missing == MissingBinTarget::Skip;
    let content = match lpm_common::read_file_capped(
        &member.folder.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => content,
        // A member linked to a folder its build makes, such as its
        // `publishConfig.directory`: its bins are known once that exists.
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            if let Some(manifest) = recorded_script_path(member.link_name, "package.json") {
                unbuilt.push(manifest);
            }
            return quiet;
        }
        Err(_) => return left_out,
    };
    if !lpm_workspace::manifest_bytes_may_contain_bin(&content) {
        return left_out;
    }
    let Ok((name, entries)) =
        lpm_workspace::parse_bin_entries_for_dir(member.folder, &content, member.link_name)
    else {
        return left_out;
    };
    if entries.is_empty() {
        return left_out;
    }
    let package_name = name.unwrap_or_else(|| member.link_name.to_string());
    let linked_under_own_name = package_name == member.link_name;
    for (cmd_name, bin_rel_path) in entries {
        if let Err(reason) = validate_bin_name(&cmd_name, &package_name) {
            if quiet {
                left_out = true;
            } else {
                tracing::warn!("workspace member bin \"{cmd_name}\" from {package_name}: {reason}");
            }
            continue;
        }
        // Followed, as the shim will be: a link to a script not built yet is
        // a script not built yet.
        if std::fs::metadata(member.folder.join(&bin_rel_path)).is_err() {
            if let Some(script) = recorded_script_path(member.link_name, &bin_rel_path) {
                unbuilt.push(script);
            }
            if quiet {
                left_out = true;
                continue;
            }
        }
        if let Err(reason) = validate_bin_target_confined(member.folder, &bin_rel_path) {
            if quiet {
                left_out = true;
            } else {
                tracing::warn!("workspace member bin {cmd_name} from {package_name}: {reason}");
            }
            continue;
        }
        // Through the project's link, so the shim follows the member.
        let mut target = project_node_modules.join(member.link_name);
        target.push(&bin_rel_path);
        #[cfg(unix)]
        {
            let script = member.folder.join(&bin_rel_path);
            let Some(relative) = pathdiff::diff_paths(&target, bin_dir) else {
                continue;
            };
            let shim = match unix_bin_invocation(&script) {
                Ok(UnixBinInvocation::Direct) => MemberShim::Link(relative),
                Ok(invocation) => {
                    MemberShim::File(unix_relative_bin_wrapper_content(&relative, &invocation))
                }
                Err(error) => {
                    if quiet {
                        left_out = true;
                    } else {
                        tracing::warn!(
                            "workspace member bin {cmd_name} from {package_name}: {error}"
                        );
                    }
                    continue;
                }
            };
            shims.push(MemberShimCandidate {
                slot: cmd_name,
                shim,
                link_name: member.link_name.to_string(),
                linked_under_own_name,
            });
        }
        #[cfg(windows)]
        {
            match crate::platform::windows_cmd_shim(bin_dir, &target, None) {
                Ok(content) => shims.push(MemberShimCandidate {
                    slot: format!("{cmd_name}.cmd"),
                    shim: MemberShim::File(content),
                    link_name: member.link_name.to_string(),
                    linked_under_own_name,
                }),
                Err(reason) => {
                    if quiet {
                        left_out = true;
                    } else {
                        tracing::warn!(
                            "workspace member bin {cmd_name} from {package_name}: {reason}"
                        );
                    }
                }
            }
        }
    }
    left_out
}

/// A wrapper that runs `invocation` on the script at `relative`, a path
/// from the wrapper's own directory, wherever that directory is.
#[cfg(unix)]
fn unix_relative_bin_wrapper_content(relative: &Path, invocation: &UnixBinInvocation) -> String {
    let mut content = String::with_capacity(relative.as_os_str().len() + 96);
    content.push_str("#!/bin/sh\nbasedir=$(dirname \"$0\")\nexec ");
    if let UnixBinInvocation::Shebang(shebang) = invocation {
        content.push_str(&shell_quote(&shebang.interpreter));
        if let Some(arg) = &shebang.arg {
            content.push(' ');
            content.push_str(&shell_quote(arg));
        }
        content.push(' ');
    }
    content.push_str("\"$basedir\"/");
    content.push_str(&shell_quote_path(relative));
    content.push_str(" \"$@\"\n");
    content
}

#[cfg(unix)]
fn link_fingerprint(target: &Path) -> String {
    let mut fingerprint = String::from("link:");
    fingerprint.push_str(&target.to_string_lossy());
    fingerprint
}

fn file_fingerprint(content: &[u8]) -> String {
    use sha2::Digest;
    format!("file:{}", hex::encode(sha2::Sha256::digest(content)))
}

/// What a record holds for an entry no member shim writes; it never
/// matches a recorded shim, which is a link or a file.
const NOT_A_SHIM: &str = "other";

/// The form of the entry at `path` as a member shim would record it; `None`
/// when nothing is there.
fn shim_fingerprint(path: &Path) -> Option<String> {
    let metadata = path.symlink_metadata().ok()?;
    if metadata.file_type().is_symlink() {
        #[cfg(unix)]
        return Some(std::fs::read_link(path).map_or_else(
            |_| NOT_A_SHIM.to_string(),
            |target| link_fingerprint(&target),
        ));
        #[cfg(not(unix))]
        return Some(NOT_A_SHIM.to_string());
    }
    if metadata.is_file() {
        return Some(
            lpm_common::read_file_capped(path, lpm_common::STATE_FILE_SIZE_CAP_BYTES).map_or_else(
                |_| NOT_A_SHIM.to_string(),
                |content| file_fingerprint(&content),
            ),
        );
    }
    Some(NOT_A_SHIM.to_string())
}

fn read_member_bins_record(path: &Path) -> std::collections::HashMap<String, String> {
    let Ok(content) =
        lpm_common::read_text_file_capped(path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
    else {
        return std::collections::HashMap::new();
    };
    content
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .filter(|(slot, fingerprint)| {
            (fingerprint.starts_with("link:") || fingerprint.starts_with("file:"))
                && crate::validate_bin_name(slot.trim_end_matches(".cmd"), slot).is_ok()
        })
        .map(|(slot, fingerprint)| (slot.to_string(), fingerprint.to_string()))
        .collect()
}

fn remove_member_bins_record(path: &Path) -> Result<(), LpmError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(LpmError::Io(error)),
    }
}

fn write_member_bins_record(path: &Path, owned: &[(String, String)]) -> Result<(), LpmError> {
    let mut content = String::with_capacity(owned.len() * 96);
    for (slot, fingerprint) in owned {
        content.push_str(slot);
        content.push('\t');
        content.push_str(fingerprint);
        content.push('\n');
    }
    lpm_common::write_file_atomic(path, content.as_bytes()).map_err(LpmError::Io)
}

/// An installed provider chosen by the caller from the consumer's dependency graph.
pub struct LifecycleBinProvider<'a> {
    pub name: &'a str,
    pub directory: &'a Path,
    /// Commands not to take from this provider, though its manifest
    /// declares them.
    pub except: &'a [&'a str],
}

/// A generated shim and the validated target used to fingerprint its executable inputs.
pub struct LifecycleBin {
    pub name: String,
    pub shim: PathBuf,
    pub target: PathBuf,
}

/// Emit dependency-local tools without changing installed package directories.
/// Providers are ordered by precedence. The first provider for a command wins.
pub fn create_lifecycle_bin_links(
    bin_dir: &Path,
    providers: &[LifecycleBinProvider<'_>],
) -> Result<Vec<LifecycleBin>, LpmError> {
    let mut specs = Vec::with_capacity(providers.len());
    let mut bins = Vec::with_capacity(providers.len());
    let mut names = HashSet::with_capacity(providers.len());
    for provider in providers {
        let content = lpm_common::read_file_capped(
            &provider.directory.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .map_err(|error| {
            LpmError::Store(format!(
                "cannot read lifecycle tool provider {}: {error}",
                provider.name
            ))
        })?;
        if !lpm_workspace::manifest_bytes_may_contain_bin(&content) {
            continue;
        }
        let (_, mut entries) =
            lpm_workspace::parse_bin_entries_for_dir(provider.directory, &content, provider.name)
                .map_err(|error| {
                LpmError::Store(format!(
                    "invalid lifecycle tools in {}: {error}",
                    provider.name
                ))
            })?;
        if entries.is_empty() {
            continue;
        }
        entries.sort_unstable();
        for (name, relative) in entries {
            if names.contains(&name) || provider.except.contains(&name.as_str()) {
                continue;
            }
            if let Err(error) = validate_bin_name(&name, provider.name) {
                tracing::warn!("rejecting lifecycle bin {name}: {error}");
                continue;
            }
            let target = match validate_bin_target(provider.directory, &relative) {
                Ok(target) => target,
                Err(error) => {
                    tracing::warn!("rejecting lifecycle bin {name}: {error}");
                    continue;
                }
            };
            #[cfg(unix)]
            let unix_invocation = match unix_bin_invocation(&target) {
                Ok(invocation) => invocation,
                Err(error) => {
                    tracing::warn!("rejecting lifecycle bin {name}: {error}");
                    continue;
                }
            };
            #[cfg(windows)]
            if !std::fs::metadata(&target).is_ok_and(|meta| meta.is_file()) {
                tracing::warn!(
                    "rejecting lifecycle bin {name}: bin target {} is not a regular file",
                    target.display()
                );
                continue;
            }
            #[cfg(windows)]
            if let Err(error) = crate::platform::windows_cmd_shim(bin_dir, &target, None) {
                tracing::warn!("rejecting lifecycle bin {name}: {error}");
                continue;
            }
            names.insert(name.clone());
            #[cfg(windows)]
            let shim = bin_dir.join(format!("{name}.cmd"));
            #[cfg(not(windows))]
            let shim = bin_dir.join(&name);
            bins.push(LifecycleBin {
                name: name.clone(),
                shim,
                target: target.clone(),
            });
            specs.push(BinLinkSpec {
                cmd_name: name,
                target,
                needs_project_node_path: false,
                #[cfg(unix)]
                unix_invocation,
            });
        }
    }
    emit_bin_specs(bin_dir, bin_dir, None, specs)?;
    Ok(bins)
}

#[cfg(unix)]
fn unix_bin_invocation(target: &Path) -> Result<UnixBinInvocation, LpmError> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = std::fs::metadata(target).map_err(|e| {
        LpmError::Store(format!(
            "failed to inspect bin target at {}: {e}",
            target.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(LpmError::Store(format!(
            "bin target {} is not a regular file",
            target.display()
        )));
    }
    if metadata.permissions().mode() & 0o111 != 0 {
        return Ok(UnixBinInvocation::Direct);
    }
    Ok(UnixBinInvocation::Shebang(read_unix_shebang(target)?))
}

#[cfg(unix)]
fn read_unix_shebang(target: &Path) -> Result<UnixShebangInvocation, LpmError> {
    let mut file = std::fs::File::open(target).map_err(|e| {
        LpmError::Store(format!(
            "failed to open non-executable bin target at {} for shebang inspection: {e}",
            target.display()
        ))
    })?;
    let mut buf = [0_u8; 512];
    let read = file.read(&mut buf).map_err(|e| {
        LpmError::Store(format!(
            "failed to read non-executable bin target at {} for shebang inspection: {e}",
            target.display()
        ))
    })?;
    let bytes = &buf[..read];
    if !bytes.starts_with(b"#!") {
        return Err(LpmError::Store(format!(
            "bin target {} is not executable and has no shebang",
            target.display()
        )));
    }
    let line_end = bytes.iter().position(|byte| *byte == b'\n').unwrap_or(read);
    let shebang = std::str::from_utf8(&bytes[2..line_end])
        .map_err(|e| {
            LpmError::Store(format!(
                "bin target {} has a non-UTF-8 shebang: {e}",
                target.display()
            ))
        })?
        .trim_end_matches('\r')
        .trim();
    let mut parts = shebang.splitn(2, char::is_whitespace);
    let interpreter = parts.next().ok_or_else(|| {
        LpmError::Store(format!(
            "bin target {} has an empty shebang",
            target.display()
        ))
    })?;
    let arg = parts
        .next()
        .map(str::trim)
        .filter(|arg| !arg.is_empty())
        .map(str::to_string);
    Ok(UnixShebangInvocation {
        interpreter: interpreter.to_string(),
        arg,
    })
}

#[cfg(unix)]
fn write_unix_bin_wrapper(
    link_path: &Path,
    target: &Path,
    project_node_modules: Option<&Path>,
    hidden_node_path: Option<&Path>,
    invocation: &UnixBinInvocation,
    fresh_bin_dir: bool,
) -> Result<(), LpmError> {
    let bin_dir = link_path.parent();
    let content = unix_bin_wrapper_content(
        bin_dir,
        target,
        project_node_modules,
        hidden_node_path,
        invocation,
    );
    if fresh_bin_dir {
        match create_unix_bin_wrapper_exclusive(link_path, content.as_bytes()) {
            Ok(()) => return Ok(()),
            Err(ExclusiveWrapperError::AlreadyExists) => {}
            Err(ExclusiveWrapperError::Fatal(error)) => return Err(error),
        }
    }
    let metadata = match link_path.symlink_metadata() {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(LpmError::Store(format!(
                "virtual-store linker: failed to inspect bin shim at {}: {error}",
                link_path.display()
            )));
        }
    };
    if metadata.as_ref().is_some_and(|metadata| {
        metadata.file_type().is_file() && !metadata.file_type().is_symlink()
    }) && lpm_common::read_file_capped(link_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
        .is_ok_and(|existing| existing == content.as_bytes())
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata
            .as_ref()
            .is_some_and(|m| m.permissions().mode() & 0o7777 == 0o755)
        {
            return Ok(());
        }
        return set_unix_bin_shim_executable(link_path);
    }
    if metadata.is_some() {
        remove_node_modules_entry(link_path, "stale bin shim")?;
    }
    match create_unix_bin_wrapper_exclusive(link_path, content.as_bytes()) {
        Ok(()) => Ok(()),
        Err(ExclusiveWrapperError::AlreadyExists) => {
            remove_node_modules_entry(link_path, "stale bin shim")?;
            std::fs::write(link_path, content).map_err(|e| {
                LpmError::Store(format!(
                    "virtual-store linker: failed to write bin shim at {}: {e}",
                    link_path.display()
                ))
            })?;
            set_unix_bin_shim_executable(link_path)
        }
        Err(ExclusiveWrapperError::Fatal(error)) => Err(error),
    }
}

#[cfg(unix)]
enum ExclusiveWrapperError {
    AlreadyExists,
    Fatal(LpmError),
}

#[cfg(unix)]
fn create_unix_bin_wrapper_exclusive(
    link_path: &Path,
    content: &[u8],
) -> Result<(), ExclusiveWrapperError> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    // Create non-executable first (`0o644`) so the shim only becomes
    // executable after its full content is written; unlink on any error.
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(link_path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(ExclusiveWrapperError::AlreadyExists);
        }
        Err(e) => {
            return Err(ExclusiveWrapperError::Fatal(LpmError::Store(format!(
                "virtual-store linker: failed to write bin shim at {}: {e}",
                link_path.display()
            ))));
        }
    };
    if let Err(e) = file.write_all(content) {
        drop(file);
        let _ = std::fs::remove_file(link_path);
        return Err(ExclusiveWrapperError::Fatal(LpmError::Store(format!(
            "virtual-store linker: failed to write bin shim at {}: {e}",
            link_path.display()
        ))));
    }
    if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o755)) {
        drop(file);
        let _ = std::fs::remove_file(link_path);
        return Err(ExclusiveWrapperError::Fatal(LpmError::Store(format!(
            "virtual-store linker: failed to mark bin shim executable at {}: {e}",
            link_path.display()
        ))));
    }
    Ok(())
}

#[cfg(unix)]
fn set_unix_bin_shim_executable(link_path: &Path) -> Result<(), LpmError> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = std::fs::metadata(link_path)
        .map_err(|e| {
            LpmError::Store(format!(
                "virtual-store linker: failed to inspect bin shim at {}: {e}",
                link_path.display()
            ))
        })?
        .permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(link_path, permissions).map_err(|e| {
        LpmError::Store(format!(
            "virtual-store linker: failed to mark bin shim executable at {}: {e}",
            link_path.display()
        ))
    })
}

#[cfg(unix)]
fn unix_bin_wrapper_content(
    bin_dir: Option<&Path>,
    target: &Path,
    project_node_modules: Option<&Path>,
    hidden_node_path: Option<&Path>,
    invocation: &UnixBinInvocation,
) -> String {
    let relative_target = bin_dir
        .and_then(|dir| pathdiff::diff_paths(target, dir))
        .filter(|rel| {
            // Keep wrapper relative when the script lives inside the project's
            // own `node_modules/` tree or a shared workspace `node_modules/.lpm/`.
            let text = rel.to_string_lossy();
            (text.starts_with("../") && !text.starts_with("../../"))
                || text.contains("/node_modules/.lpm/")
        });
    let relative_hidden = hidden_node_path.and_then(|hidden| {
        bin_dir
            .and_then(|dir| pathdiff::diff_paths(hidden, dir))
            .filter(|rel| {
                let text = rel.to_string_lossy();
                (text.starts_with("../") && !text.starts_with("../../"))
                    || text.contains("/node_modules/.lpm/")
            })
    });
    let mut content = String::with_capacity(target.as_os_str().len() + 192);
    content.push_str("#!/bin/sh\n");
    if relative_target.is_some() {
        content.push_str(
            "p=\"$0\"\nwhile [ -L \"$p\" ]; do\n  d=$(CDPATH= cd -- \"$(dirname -- \"$p\")\" && pwd)\n  t=$(readlink -- \"$p\") || break\n  case \"$t\" in /*) p=\"$t\" ;; *) p=\"$d/$t\" ;; esac\ndone\nbasedir=$(CDPATH= cd -- \"$(dirname -- \"$p\")\" && pwd)\n",
        );
    }
    if let Some(project_node_modules) = project_node_modules {
        if relative_target.is_some() {
            match (hidden_node_path, relative_hidden.as_deref()) {
                (Some(_), Some(rel_hidden)) => {
                    content
                        .push_str("NODE_PATH=\"$basedir/..${NODE_PATH:+:$NODE_PATH}:$basedir/\"");
                    content.push_str(&shell_quote_path(rel_hidden));
                    content.push_str("\nexport NODE_PATH\n");
                }
                (Some(abs_hidden), None) => {
                    content.push_str("NODE_PATH=\"$basedir/..${NODE_PATH:+:$NODE_PATH}:\"");
                    content.push_str(&shell_quote_path(abs_hidden));
                    content.push_str("\nexport NODE_PATH\n");
                }
                (None, _) => {
                    content.push_str(
                        "NODE_PATH=\"$basedir/..${NODE_PATH:+:$NODE_PATH}\"\nexport NODE_PATH\n",
                    );
                }
            }
        } else {
            content.push_str("NODE_PATH=");
            content.push_str(&shell_quote_path(project_node_modules));
            content.push_str("${NODE_PATH:+:$NODE_PATH}");
            if let Some(abs_hidden) = hidden_node_path {
                content.push(':');
                content.push_str(&shell_quote_path(abs_hidden));
            }
            content.push_str("\nexport NODE_PATH\n");
        }
    }
    let target_expr = match relative_target {
        Some(rel) => format!("\"$basedir\"/{}", shell_quote_path(&rel)),
        None => shell_quote_path(target),
    };
    content.push_str("exec ");
    match invocation {
        UnixBinInvocation::Direct => content.push_str(&target_expr),
        UnixBinInvocation::Shebang(shebang) => {
            content.push_str(&shell_quote(&shebang.interpreter));
            if let Some(arg) = &shebang.arg {
                content.push(' ');
                content.push_str(&shell_quote(arg));
            }
            content.push(' ');
            content.push_str(&target_expr);
        }
    }
    content.push_str(" \"$@\"\n");
    content
}

#[cfg(unix)]
fn shell_quote_path(path: &Path) -> String {
    shell_quote(path.to_string_lossy().as_ref())
}

#[cfg(unix)]
fn shell_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

/// The hidden fallback a global-mode member shares at its workspace root.
fn workspace_hidden_fallback(project_dir: &Path) -> Option<PathBuf> {
    super::ProjectOwnershipManifest::read_from(project_dir)
        .filter(|manifest| manifest.is_global_virtual_store() && !manifest.strict_hoist)?;
    let location = lpm_workspace::find_workspace_location(project_dir)
        .ok()
        .flatten()
        .filter(|location| location.undeclared_project.is_none())?;
    Some(
        super::workspace_global_fallback_store(&location.root)
            .join(super::project_store::PROJECT_HIDDEN_NODE_MODULES),
    )
    .filter(|hidden| hidden.is_dir())
}

/// Refreshes `.bin/` shims ONLY for the direct dependencies listed in
/// `rebuilt_packages` (`(root_link_name, pkg_dir)`), reusing the linker's real
/// bin-shim emitter (including `NODE_PATH` wrappers on shared workspace stores
/// and Windows, `validate_bin_name`, `validate_bin_target_confined`, and
/// `windows_cmd_shim` / `validate_cmd_path`).
///
/// Never prunes `node_modules/.lpm/` or unrelated `.bin/` shims, never removes
/// a real directory at `.bin/<cmd>`, and never overwrites an existing shim
/// whose target belongs to a different still-existing package.
pub fn reconcile_rebuilt_package_bins(
    project_dir: &Path,
    rebuilt_packages: &[(String, PathBuf)],
    is_shared_workspace_store: bool,
) -> Result<usize, LpmError> {
    if rebuilt_packages.is_empty() {
        return Ok(0);
    }
    let project_node_modules = project_dir.join("node_modules");
    if project_node_modules.symlink_metadata().is_err() {
        return Ok(0);
    }
    crate::validate_project_node_modules(project_dir)?;

    let bin_dir = project_node_modules.join(".bin");
    let canon_project_nm = project_node_modules
        .canonicalize()
        .unwrap_or_else(|_| project_node_modules.clone());
    let mut sorted_packages: Vec<(&str, &Path)> = rebuilt_packages
        .iter()
        .map(|(name, dir)| (name.as_str(), dir.as_path()))
        .collect();
    sorted_packages.sort_unstable();

    let mut emitted_names: Vec<String> = Vec::new();
    let mut linked_count = 0usize;
    let mut canon_bin_dir: Option<PathBuf> = None;

    for (root_name, pkg_dir) in sorted_packages {
        let pkg_json_path = pkg_dir.join("package.json");
        let Ok(content) =
            lpm_common::read_file_capped(&pkg_json_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        else {
            continue;
        };
        if !lpm_workspace::manifest_bytes_may_contain_bin(&content) {
            continue;
        }
        let Ok((pkg_name_opt, mut entries)) =
            lpm_workspace::parse_bin_entries_for_dir(pkg_dir, &content, root_name)
        else {
            continue;
        };
        if entries.is_empty() {
            continue;
        }
        entries.sort_unstable();
        let pkg_name = pkg_name_opt.as_deref().unwrap_or(root_name);
        let canon_pkg_dir = pkg_dir
            .canonicalize()
            .unwrap_or_else(|_| pkg_dir.to_path_buf());
        let outside_project_nm =
            is_shared_workspace_store || !canon_pkg_dir.starts_with(&canon_project_nm);
        #[cfg(windows)]
        let needs_project_node_path =
            outside_project_nm || manifest_declares_deps_or_peers(&content);
        #[cfg(not(windows))]
        let needs_project_node_path = outside_project_nm;

        for (cmd_name, bin_rel_path) in entries {
            if let Err(reason) = validate_bin_name(&cmd_name, pkg_name) {
                tracing::warn!(
                    "reconcile rebuilt bins: rejecting bin \"{cmd_name}\" from {pkg_name}: {reason}"
                );
                continue;
            }
            if let Err(reason) = validate_bin_target_confined(pkg_dir, &bin_rel_path) {
                tracing::warn!(
                    "reconcile rebuilt bins: rejecting bin {cmd_name} from {pkg_name}: {reason}"
                );
                continue;
            }
            let bin_target = pkg_dir.join(&bin_rel_path);
            let Ok(canon_target) = bin_target.canonicalize() else {
                continue;
            };
            if !std::fs::metadata(&canon_target).is_ok_and(|m| m.is_file()) {
                continue;
            }
            let canon_bin_dir = match canon_bin_dir.as_ref() {
                Some(dir) => dir,
                None => {
                    ensure_bin_dir(&bin_dir)?;
                    let resolved = bin_dir.canonicalize().unwrap_or_else(|_| bin_dir.clone());
                    canon_bin_dir.insert(resolved)
                }
            };
            #[cfg(windows)]
            let shim_name = format!("{cmd_name}.cmd");
            #[cfg(not(windows))]
            let shim_name = cmd_name.clone();
            let shim_path = canon_bin_dir.join(&shim_name);

            if let Ok(existing_meta) = shim_path.symlink_metadata() {
                if existing_meta.is_dir() && !lpm_common::is_symlink_or_junction(&existing_meta) {
                    tracing::warn!(
                        "reconcile rebuilt bins: refusing to overwrite real directory at {}",
                        shim_path.display()
                    );
                    continue;
                }
                if existing_bin_shim_owned_by_other_package(
                    canon_bin_dir,
                    &shim_path,
                    &existing_meta,
                    &canon_pkg_dir,
                ) {
                    continue;
                }
            }

            let global_manifest = super::ProjectOwnershipManifest::read_from(project_dir)
                .filter(super::ProjectOwnershipManifest::is_global_virtual_store);
            let hidden_node_path = if let Some(manifest) = global_manifest {
                (needs_project_node_path && !manifest.strict_hoist)
                    .then(|| {
                        workspace_hidden_fallback(project_dir).or_else(|| {
                            Some(super::project_hidden_node_modules_dir(project_dir))
                                .filter(|hidden| hidden.is_dir())
                        })
                    })
                    .flatten()
            } else if needs_project_node_path {
                canon_pkg_dir
                    .ancestors()
                    .find(|ancestor| {
                        // `~/.lpm` holds the global store, so the name alone
                        // doesn't make a folder a project's virtual store.
                        ancestor.ends_with(Path::new("node_modules").join(".lpm"))
                    })
                    .map(|store_root| {
                        store_root.join(super::project_store::PROJECT_HIDDEN_NODE_MODULES)
                    })
                    .or_else(|| {
                        Some(
                            canon_project_nm
                                .join(".lpm")
                                .join(super::project_store::PROJECT_HIDDEN_NODE_MODULES),
                        )
                    })
                    .filter(|hidden| hidden.is_dir())
            } else {
                None
            };

            #[cfg(unix)]
            {
                let unix_invocation = match unix_bin_invocation(&canon_target) {
                    Ok(invocation) => invocation,
                    Err(error) => {
                        tracing::warn!(
                            "reconcile rebuilt bins: skipping bin {cmd_name} from {pkg_name}: {error}"
                        );
                        continue;
                    }
                };
                if needs_project_node_path || !matches!(unix_invocation, UnixBinInvocation::Direct)
                {
                    let project_nm = needs_project_node_path.then_some(canon_project_nm.as_path());
                    write_unix_bin_wrapper(
                        &shim_path,
                        &canon_target,
                        project_nm,
                        hidden_node_path.as_deref(),
                        &unix_invocation,
                        false,
                    )?;
                } else {
                    let relative = pathdiff::diff_paths(&canon_target, canon_bin_dir)
                        .unwrap_or_else(|| canon_target.clone());
                    if std::fs::read_link(&shim_path).is_ok_and(|existing| existing == relative) {
                        emitted_names.push(shim_name);
                        linked_count += 1;
                        continue;
                    }
                    if shim_path.symlink_metadata().is_ok() {
                        remove_node_modules_entry(&shim_path, "stale bin shim")?;
                    }
                    std::os::unix::fs::symlink(&relative, &shim_path).map_err(|e| {
                        LpmError::Store(format!(
                            "virtual-store linker: failed to create bin shim {} → {}: {e}",
                            shim_path.display(),
                            relative.display()
                        ))
                    })?;
                }
            }

            #[cfg(windows)]
            {
                let through_root_link = project_node_modules.join(root_name).join(&bin_rel_path);
                let node_path = needs_project_node_path.then_some(project_node_modules.as_path());
                let cmd_content = match crate::platform::windows_cmd_shim_with_hidden(
                    &bin_dir,
                    &through_root_link,
                    node_path,
                    hidden_node_path.as_deref(),
                ) {
                    Ok(content) => content,
                    Err(reason) => {
                        tracing::warn!(
                            "reconcile rebuilt bins: skipping .cmd shim for {cmd_name}: {reason}"
                        );
                        continue;
                    }
                };
                let existing_matches =
                    lpm_common::read_file_capped(&shim_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
                        .is_ok_and(|existing| existing == cmd_content.as_bytes());
                if !existing_matches {
                    if shim_path.symlink_metadata().is_ok() {
                        remove_node_modules_entry(&shim_path, "stale .cmd shim")?;
                    }
                    std::fs::write(&shim_path, cmd_content).map_err(|e| {
                        LpmError::Store(format!(
                            "virtual-store linker: failed to write .cmd shim at {}: {e}",
                            shim_path.display()
                        ))
                    })?;
                }
            }

            emitted_names.push(shim_name);
            linked_count += 1;
        }
    }

    if !emitted_names.is_empty() {
        if let Some(mut manifest) = super::ProjectOwnershipManifest::read_from(project_dir)
            && let Some(bin_shims) = &mut manifest.bin_shims
        {
            let mut changed = false;
            for name in &emitted_names {
                if !bin_shims.contains(name) {
                    bin_shims.push(name.clone());
                    changed = true;
                }
            }
            if changed {
                bin_shims.sort_unstable();
                bin_shims.dedup();
                manifest.write_atomic(project_dir)?;
            }
        }
        if let Some(mut manifest) = super::HoistedV2Manifest::read_from(project_dir)
            && let Some(bin_shims) = &mut manifest.bin_shims
        {
            let mut changed = false;
            for name in &emitted_names {
                if !bin_shims.contains(name) {
                    bin_shims.push(name.clone());
                    changed = true;
                }
            }
            if changed {
                bin_shims.sort_unstable();
                bin_shims.dedup();
                manifest.write_atomic(project_dir)?;
            }
        }
    }

    Ok(linked_count)
}

#[cfg(windows)]
fn manifest_declares_deps_or_peers(content: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(content) else {
        return true;
    };
    ["dependencies", "optionalDependencies", "peerDependencies"]
        .iter()
        .any(|key| {
            val.get(*key)
                .and_then(serde_json::Value::as_object)
                .is_some_and(|obj| !obj.is_empty())
        })
}

/// Returns `true` if the existing `.bin/<shim>` entry is a symlink or LPM
/// wrapper whose target either resolves inside one of `omitted_canon_dirs` or
/// is now dangling (`NotFound`). Returns `false` for real directories, unknown
/// custom files, or shims pointing into surviving packages.
pub fn bin_shim_points_into_any_dir(
    bin_dir: &Path,
    shim_path: &Path,
    omitted_canon_dirs: &[PathBuf],
) -> bool {
    let Ok(meta) = shim_path.symlink_metadata() else {
        return false;
    };
    if meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta) {
        return false;
    }
    #[cfg(unix)]
    {
        let target = if meta.file_type().is_symlink() {
            let Ok(raw) = std::fs::read_link(shim_path) else {
                return false;
            };
            if raw.is_absolute() {
                raw
            } else {
                bin_dir.join(raw)
            }
        } else if meta.is_file() {
            let Ok(bytes) =
                lpm_common::read_file_capped(shim_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
            else {
                return false;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return false;
            };
            let Some(target) = extract_unix_wrapper_target(bin_dir, text) else {
                return false;
            };
            target
        } else {
            return false;
        };
        match target.canonicalize() {
            Ok(canon) => omitted_canon_dirs.iter().any(|dir| canon.starts_with(dir)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        }
    }
    #[cfg(windows)]
    {
        let target = if lpm_common::is_symlink_or_junction(&meta) {
            shim_path.to_path_buf()
        } else if meta.is_file() {
            let Ok(bytes) =
                lpm_common::read_file_capped(shim_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
            else {
                return false;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return false;
            };
            let Some(target) = extract_windows_cmd_shim_target(bin_dir, text) else {
                return false;
            };
            target
        } else {
            return false;
        };
        match target.canonicalize() {
            Ok(canon) => omitted_canon_dirs.iter().any(|dir| canon.starts_with(dir)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        }
    }
}

fn existing_bin_shim_owned_by_other_package(
    bin_dir: &Path,
    shim_path: &Path,
    meta: &std::fs::Metadata,
    canon_pkg_dir: &Path,
) -> bool {
    #[cfg(unix)]
    {
        if meta.file_type().is_symlink() {
            let Ok(raw) = std::fs::read_link(shim_path) else {
                return false;
            };
            let resolved = if raw.is_absolute() {
                raw
            } else {
                bin_dir.join(raw)
            };
            return resolved
                .canonicalize()
                .is_ok_and(|canon| !canon.starts_with(canon_pkg_dir));
        }
        if meta.is_file() {
            let Ok(bytes) =
                lpm_common::read_file_capped(shim_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
            else {
                return true;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return true;
            };
            let Some(target) = extract_unix_wrapper_target(bin_dir, text) else {
                // Unknown custom file in `.bin/` — preserve it rather than overwriting.
                return true;
            };
            return target
                .canonicalize()
                .is_ok_and(|canon| !canon.starts_with(canon_pkg_dir));
        }
        false
    }
    #[cfg(windows)]
    {
        if lpm_common::is_symlink_or_junction(meta) {
            return shim_path
                .canonicalize()
                .is_ok_and(|canon| !canon.starts_with(canon_pkg_dir));
        }
        if meta.is_file() {
            let Ok(bytes) =
                lpm_common::read_file_capped(shim_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
            else {
                return true;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return true;
            };
            let Some(target) = extract_windows_cmd_shim_target(bin_dir, text) else {
                return true;
            };
            return target
                .canonicalize()
                .is_ok_and(|canon| !canon.starts_with(canon_pkg_dir));
        }
        false
    }
}

#[cfg(unix)]
fn extract_unix_wrapper_target(bin_dir: &Path, content: &str) -> Option<PathBuf> {
    let exec_line = content
        .lines()
        .rev()
        .find(|line| line.starts_with("exec "))?;
    let trimmed = exec_line.strip_suffix(" \"$@\"")?;
    let quoted_end = trimmed.rfind('\'')?;
    let prefix = &trimmed[..quoted_end];
    // Walk backwards to find the opening single quote (skipping escaped `'\''`).
    let bytes = prefix.as_bytes();
    let mut idx = bytes.len();
    let mut open_quote = None;
    while idx > 0 {
        idx -= 1;
        if bytes[idx] == b'\'' {
            if idx >= 3
                && bytes[idx - 1] == b'\''
                && bytes[idx - 2] == b'\\'
                && bytes[idx - 3] == b'\''
            {
                idx -= 3;
                continue;
            }
            open_quote = Some(idx);
            break;
        }
    }
    let start = open_quote?;
    let raw_quoted = &prefix[start + 1..];
    let unquoted = raw_quoted.replace("'\\''", "'");
    if prefix[..start].ends_with("\"$basedir\"/") {
        Some(bin_dir.join(unquoted))
    } else {
        Some(PathBuf::from(unquoted))
    }
}

#[cfg(windows)]
fn extract_windows_cmd_shim_target(bin_dir: &Path, content: &str) -> Option<PathBuf> {
    for line in content.lines().rev() {
        let trimmed = line.trim();
        let Some(before_args) = trimmed.strip_suffix(" %*") else {
            continue;
        };
        let Some(end_quote) = before_args.rfind('"') else {
            continue;
        };
        let Some(start_quote) = before_args[..end_quote].rfind('"') else {
            continue;
        };
        let target_expr = &before_args[start_quote + 1..end_quote];
        if let Some(rel) = target_expr.strip_prefix("%dp0%") {
            return Some(bin_dir.join(rel.trim_start_matches(['\\', '/'])));
        }
        return Some(PathBuf::from(target_expr));
    }
    None
}

#[cfg(all(test, unix))]
mod wrapper_target_tests {
    use super::*;

    #[test]
    fn extract_unix_wrapper_target_unescapes_single_quotes_in_target_path() {
        let bin_dir = Path::new("/tmp/project/node_modules/.bin");
        let rel = "../pkg/it's-a'tool/cli.js";
        let quoted = shell_quote(rel);
        let wrapper =
            format!("#!/bin/sh\nbasedir=$(dirname \"$0\")\nexec \"$basedir\"/{quoted} \"$@\"\n");
        let extracted = extract_unix_wrapper_target(bin_dir, &wrapper)
            .expect("wrapper target with single quotes should parse");
        assert_eq!(extracted, bin_dir.join(rel));

        let abs = "/tmp/it's-quoted/bin/cli'";
        let abs_wrapper = format!("#!/bin/sh\nexec {} \"$@\"\n", shell_quote(abs));
        let extracted_abs = extract_unix_wrapper_target(bin_dir, &abs_wrapper)
            .expect("absolute wrapper target ending in single quote should parse");
        assert_eq!(extracted_abs, PathBuf::from(abs));
    }
}
