use std::collections::HashSet;
#[cfg(unix)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::LpmError;
use lpm_store::v2::Store;

use super::V2Target;
use super::compat_island::{CompatibilityLinks, manifest_needs_bin_compatibility};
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
    remove_node_modules_entry(&bin_dir, "stale bin directory")
}

fn ensure_bin_dir(bin_dir: &Path) -> Result<(), LpmError> {
    match bin_dir.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata) => {
            return Ok(());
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

    std::fs::create_dir_all(bin_dir).map_err(|e| {
        LpmError::Store(format!(
            "virtual-store linker: failed to create .bin/ at {}: {e}",
            bin_dir.display()
        ))
    })?;
    ensure_real_dir(bin_dir, "project .bin directory")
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

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !desired.contains(&name) {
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
pub(super) fn create_bin_links_v2(
    project_dir: &Path,
    targets: &[Arc<V2Target>],
    store: &Store,
    key_map: &KeyMap,
    compatibility_links: &CompatibilityLinks,
) -> Result<usize, LpmError> {
    let bin_dir = project_dir.join("node_modules").join(".bin");
    let project_node_modules = project_dir.join("node_modules");

    // Scratch `PathBuf`s reused across iterations: the per-iteration
    // paths build into reusable buffers rather than allocating fresh
    // each loop turn (~4×N PathBuf allocations saved for an install
    // with N direct deps × ~2 bin entries each).
    let mut pkg_json_path = PathBuf::with_capacity(256);
    let mut bin_target = PathBuf::with_capacity(256);
    let mut specs = Vec::with_capacity(targets.len());

    for v2t in targets {
        if !is_direct(&v2t.target) {
            continue;
        }
        let key = match key_map.get_for(v2t) {
            Some(k) => k,
            None => continue,
        };
        let compatibility_pkg_dir = compatibility_links.package_dir_for_key(key);
        let pkg_dir = compatibility_pkg_dir
            .map_or_else(|| store.paths().link_package_dir(key), Path::to_path_buf);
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

        let bin_config = match lpm_workspace::parse_bin_field(&content) {
            Ok(Some(b)) => b,
            Ok(None) => continue,
            Err(e) => {
                tracing::debug!(
                    "virtual-store linker: skipping bin links for {}: failed to parse package.json: {e}",
                    v2t.target.name
                );
                continue;
            }
        };
        let entries = bin_config.entries(&v2t.target.name);
        if entries.is_empty() {
            continue;
        }
        let needs_project_node_path =
            compatibility_pkg_dir.is_none() && manifest_needs_bin_compatibility(&content);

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
            // The project's root link leads to the same package directory,
            // except for a compatibility copy, which lives in the project.
            #[cfg(windows)]
            let target = match (compatibility_pkg_dir, root_link_names(&v2t.target).first()) {
                (None, Some(root_name)) => project_node_modules.join(root_name).join(&bin_rel_path),
                _ => bin_target.clone(),
            };
            #[cfg(unix)]
            let target = bin_target.clone();
            specs.push(BinLinkSpec {
                cmd_name,
                target,
                needs_project_node_path,
                #[cfg(unix)]
                unix_invocation,
            });
        }
    }

    if specs.is_empty() {
        clear_bin_dir(project_dir)?;
        return Ok(0);
    }

    emit_bin_specs(&bin_dir, &project_node_modules, specs)
}

fn emit_bin_specs(
    bin_dir: &Path,
    project_node_modules: &Path,
    specs: Vec<BinLinkSpec>,
) -> Result<usize, LpmError> {
    ensure_bin_dir(bin_dir)?;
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

    let mut link_path = PathBuf::with_capacity(bin_dir.as_os_str().len() + 64);
    let mut count = 0usize;
    for spec in specs {
        link_path.clear();
        link_path.push(bin_dir);
        link_path.push(&spec.cmd_name);

        #[cfg(unix)]
        {
            if spec.needs_project_node_path
                || !matches!(spec.unix_invocation, UnixBinInvocation::Direct)
            {
                let project_node_modules =
                    spec.needs_project_node_path.then_some(project_node_modules);
                write_unix_bin_wrapper(
                    &link_path,
                    &spec.target,
                    project_node_modules,
                    &spec.unix_invocation,
                )?;
            } else {
                let relative = pathdiff::diff_paths(&spec.target, bin_dir)
                    .unwrap_or_else(|| spec.target.clone());
                if std::fs::read_link(&link_path).is_ok_and(|existing| existing == relative) {
                    count += 1;
                    continue;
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
        }

        #[cfg(windows)]
        {
            // Windows: emit a `.cmd` shim that invokes node.exe
            // on the script. Mirrors v1's hoisted/.bin emission.
            // (Junction-style symlinks to script files don't run
            // under cmd.exe; `.cmd` shim is the cross-version
            // path that works on every Windows lpm has shipped
            // on.)
            let node_path = spec.needs_project_node_path.then_some(project_node_modules);
            let cmd_content =
                match crate::platform::windows_cmd_shim(bin_dir, &spec.target, node_path) {
                    Ok(content) => content,
                    Err(reason) => {
                        tracing::warn!(
                            "virtual-store linker: skipping .cmd shim for {}: {reason}",
                            spec.cmd_name
                        );
                        continue;
                    }
                };
            let cmd_path = bin_dir.join(format!("{}.cmd", spec.cmd_name));
            if lpm_common::read_file_capped(&cmd_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
                .is_ok_and(|existing| existing == cmd_content.as_bytes())
            {
                count += 1;
                continue;
            }
            if cmd_path.symlink_metadata().is_ok() {
                remove_node_modules_entry(&cmd_path, "stale .cmd shim")?;
            }
            std::fs::write(&cmd_path, cmd_content).map_err(|e| {
                LpmError::Store(format!(
                    "virtual-store linker: failed to write .cmd shim at {}: {e}",
                    cmd_path.display()
                ))
            })?;
        }
        count += 1;
    }
    Ok(count)
}

/// A workspace member a project links, by the name it links it under and
/// the folder its link names.
pub struct WorkspaceMemberBinSource<'a> {
    pub link_name: &'a str,
    pub folder: &'a Path,
}

/// Where the record of the member shims [`link_workspace_member_bins`]
/// wrote lives: beside the shims, outside `.bin`, which the linker
/// reconciles to its own.
const WORKSPACE_MEMBER_BINS_RECORD: &str = ".lpm/.workspace-member-bins";

/// Write `node_modules/.bin` shims for the bins of the workspace members a
/// project links. Each reaches its script through the project's own link to
/// the member, so an edit to the member's script is live.
///
/// A command a dependency's shim already holds keeps it. The shims this
/// writes are recorded with their exact form, so a later install replaces or
/// removes only a shim that is still its own: a shim another writer put in
/// the same place since stays. Returns the number of member shims in place.
pub fn link_workspace_member_bins(
    project_dir: &Path,
    members: &[WorkspaceMemberBinSource<'_>],
) -> Result<usize, LpmError> {
    let project_node_modules = project_dir.join("node_modules");
    let bin_dir = project_node_modules.join(".bin");
    let record_path = project_node_modules.join(WORKSPACE_MEMBER_BINS_RECORD);
    let previous = read_member_bins_record(&record_path);

    let mut desired: Vec<(String, MemberShim)> = Vec::new();
    for member in members {
        member_shims(&project_node_modules, &bin_dir, member, &mut desired);
    }

    let mut owned: Vec<(String, String)> = Vec::with_capacity(desired.len());
    let wanted: HashSet<&str> = desired.iter().map(|(slot, _)| slot.as_str()).collect();
    for (slot, recorded) in &previous {
        if wanted.contains(slot.as_str()) {
            continue;
        }
        let path = bin_dir.join(slot);
        if shim_fingerprint(&path).as_deref() == Some(recorded.as_str()) {
            remove_node_modules_entry(&path, "stale workspace member bin shim")?;
        }
    }
    if !desired.is_empty() {
        ensure_bin_dir(&bin_dir)?;
    }
    for (slot, shim) in desired {
        let path = bin_dir.join(&slot);
        let fingerprint = shim.fingerprint();
        match shim_fingerprint(&path) {
            None => {}
            Some(current) if current == fingerprint => {
                owned.push((slot, fingerprint));
                continue;
            }
            Some(current) if previous.get(&slot) == Some(&current) => {
                remove_node_modules_entry(&path, "stale workspace member bin shim")?;
            }
            Some(_) => continue,
        }
        shim.write(&path)?;
        owned.push((slot, fingerprint));
    }
    write_member_bins_record(&record_path, &owned)?;
    Ok(owned.len())
}

/// A member shim as it is written: a link to the script, or a file.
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
fn member_shims(
    project_node_modules: &Path,
    bin_dir: &Path,
    member: &WorkspaceMemberBinSource<'_>,
    shims: &mut Vec<(String, MemberShim)>,
) {
    let Ok(content) = lpm_common::read_file_capped(
        &member.folder.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) else {
        return;
    };
    if !lpm_workspace::manifest_bytes_may_contain_bin(&content) {
        return;
    }
    let Ok(Some(bin_config)) = lpm_workspace::parse_bin_field(&content) else {
        return;
    };
    let package_name = serde_json::from_slice::<serde_json::Value>(&content)
        .ok()
        .and_then(|manifest| manifest.get("name")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| member.link_name.to_string());
    for (cmd_name, bin_rel_path) in bin_config.entries(&package_name) {
        if let Err(reason) = validate_bin_name(&cmd_name, &package_name) {
            tracing::warn!("workspace member bin \"{cmd_name}\" from {package_name}: {reason}");
            continue;
        }
        if let Err(reason) = validate_bin_target_confined(member.folder, &bin_rel_path) {
            tracing::warn!("workspace member bin {cmd_name} from {package_name}: {reason}");
            continue;
        }
        // Through the project's link, so the shim follows the member.
        let mut target = project_node_modules.join(member.link_name);
        target.push(&bin_rel_path);
        #[cfg(unix)]
        {
            let script = member.folder.join(&bin_rel_path);
            let shim = match unix_bin_invocation(&script) {
                Ok(UnixBinInvocation::Direct) => {
                    MemberShim::Link(pathdiff::diff_paths(&target, bin_dir).unwrap_or(target))
                }
                Ok(invocation) => {
                    MemberShim::File(unix_bin_wrapper_content(&target, None, &invocation))
                }
                Err(error) => {
                    tracing::warn!("workspace member bin {cmd_name} from {package_name}: {error}");
                    continue;
                }
            };
            shims.push((cmd_name, shim));
        }
        #[cfg(windows)]
        {
            match crate::platform::windows_cmd_shim(bin_dir, &target, None) {
                Ok(content) => shims.push((format!("{cmd_name}.cmd"), MemberShim::File(content))),
                Err(reason) => {
                    tracing::warn!("workspace member bin {cmd_name} from {package_name}: {reason}");
                }
            }
        }
    }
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

/// The form of the entry at `path` as a member shim would record it; `None`
/// when nothing is there.
fn shim_fingerprint(path: &Path) -> Option<String> {
    let metadata = path.symlink_metadata().ok()?;
    if metadata.file_type().is_symlink() {
        #[cfg(unix)]
        return Some(
            std::fs::read_link(path)
                .map(|target| link_fingerprint(&target))
                .unwrap_or_default(),
        );
        #[cfg(not(unix))]
        return Some(String::new());
    }
    if metadata.is_file() {
        return Some(
            lpm_common::read_file_capped(path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
                .map(|content| file_fingerprint(&content))
                .unwrap_or_default(),
        );
    }
    Some(String::new())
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
        .filter(|(slot, _)| crate::validate_bin_name(slot.trim_end_matches(".cmd"), slot).is_ok())
        .map(|(slot, fingerprint)| (slot.to_string(), fingerprint.to_string()))
        .collect()
}

fn write_member_bins_record(path: &Path, owned: &[(String, String)]) -> Result<(), LpmError> {
    if owned.is_empty() {
        return match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(LpmError::Io(error)),
        };
    }
    let mut content = String::with_capacity(owned.len() * 96);
    for (slot, fingerprint) in owned {
        content.push_str(slot);
        content.push('\t');
        content.push_str(fingerprint);
        content.push('\n');
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(LpmError::Io)?;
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
        let Some(config) = lpm_workspace::parse_bin_field(&content).map_err(|error| {
            LpmError::Store(format!(
                "invalid lifecycle tools in {}: {error}",
                provider.name
            ))
        })?
        else {
            continue;
        };
        let mut entries = config.entries(provider.name);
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
    emit_bin_specs(bin_dir, bin_dir, specs)?;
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
    invocation: &UnixBinInvocation,
) -> Result<(), LpmError> {
    let content = unix_bin_wrapper_content(target, project_node_modules, invocation);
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
        return set_unix_bin_shim_executable(link_path);
    }
    if metadata.is_some() {
        remove_node_modules_entry(link_path, "stale bin shim")?;
    }
    std::fs::write(link_path, content).map_err(|e| {
        LpmError::Store(format!(
            "virtual-store linker: failed to write bin shim at {}: {e}",
            link_path.display()
        ))
    })?;
    set_unix_bin_shim_executable(link_path)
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
    target: &Path,
    project_node_modules: Option<&Path>,
    invocation: &UnixBinInvocation,
) -> String {
    let mut content = String::with_capacity(target.as_os_str().len() + 96);
    content.push_str("#!/bin/sh\n");
    if let Some(project_node_modules) = project_node_modules {
        content.push_str("NODE_PATH=");
        content.push_str(&shell_quote_path(project_node_modules));
        content.push_str("${NODE_PATH:+:$NODE_PATH}\nexport NODE_PATH\n");
    }
    content.push_str("exec ");
    match invocation {
        UnixBinInvocation::Direct => content.push_str(&shell_quote_path(target)),
        UnixBinInvocation::Shebang(shebang) => {
            content.push_str(&shell_quote(&shebang.interpreter));
            if let Some(arg) = &shebang.arg {
                content.push(' ');
                content.push_str(&shell_quote(arg));
            }
            content.push(' ');
            content.push_str(&shell_quote_path(target));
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
