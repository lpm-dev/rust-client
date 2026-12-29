//! Local-domain route planning for the dev proxy.

use crate::lpm_json::LpmJsonConfig;
use lpm_common::LocalTarget;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDomainRoute {
    /// Hostname requested by `lpm.json`.
    pub host: String,
    /// Verified loopback endpoint owned by the child service.
    pub upstream: LocalTarget,
    /// Service name for multi-service routes; `None` for single-script `lpm dev`.
    pub service: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalDomainRoutePlan {
    /// Reverse-proxy routes to register.
    pub routes: Vec<LocalDomainRoute>,
    /// Hostnames that need leaf certificate SAN coverage.
    pub extra_hostnames: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsFilePlan {
    pub path: PathBuf,
    pub backup_path: PathBuf,
    pub block_id: String,
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsFileCleanPlan {
    pub path: PathBuf,
    pub backup_path: PathBuf,
    pub block_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsFileCleanOutcome {
    pub path: PathBuf,
    pub backup_path: PathBuf,
    pub removed_blocks: usize,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostsFileCleanError {
    CountChanged { expected: usize, actual: usize },
    Operation(String),
}

impl std::fmt::Display for HostsFileCleanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CountChanged { expected, actual } => write!(
                f,
                "hosts file block count changed from {expected} to {actual}; run `lpm hosts clean` again to review the new count"
            ),
            Self::Operation(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for HostsFileCleanError {}

impl From<String> for HostsFileCleanError {
    fn from(message: String) -> Self {
        Self::Operation(message)
    }
}

fn check_hosts_clean_count(expected: usize, actual: usize) -> Result<(), HostsFileCleanError> {
    if expected != actual {
        return Err(HostsFileCleanError::CountChanged { expected, actual });
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedHostsFile {
    path: PathBuf,
    backup_path: PathBuf,
    block_id: String,
    changed: bool,
}

impl ManagedHostsFile {
    pub fn from_plan(plan: &HostsFilePlan, changed: bool) -> Self {
        Self {
            path: plan.path.clone(),
            backup_path: plan.backup_path.clone(),
            block_id: plan.block_id.clone(),
            changed,
        }
    }

    pub fn changed(&self) -> bool {
        self.changed
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn block_id(&self) -> &str {
        &self.block_id
    }

    pub fn release(self) -> Result<bool, String> {
        remove_managed_hosts_file_block(&self.path, &self.backup_path, &self.block_id)
    }
}

/// Return configured local-domain hosts in deterministic route-planning order.
pub fn configured_hostnames(config: &LpmJsonConfig) -> Vec<String> {
    let mut hosts = Vec::new();

    let mut service_names: Vec<&String> = config.services.keys().collect();
    service_names.sort();
    for service_name in service_names {
        if let Some(host) = config.services[service_name].host.as_ref() {
            hosts.push(host.clone());
        }
    }
    if let Some(proxy_host) = config.proxy.as_ref().and_then(|proxy| proxy.host.as_ref()) {
        hosts.push(proxy_host.clone());
    }

    dedupe_hostnames(hosts)
}

pub fn plan_hosts_file_update(
    project_dir: &Path,
    hostnames: &[String],
) -> Result<Option<HostsFilePlan>, String> {
    let hosts = hostnames_requiring_hosts_file(hostnames);
    if hosts.is_empty() {
        return Ok(None);
    }

    Ok(Some(HostsFilePlan {
        path: hosts_file_path(),
        backup_path: hosts_backup_path()?,
        block_id: managed_hosts_block_id(project_dir),
        hosts,
    }))
}

pub fn hostnames_requiring_hosts_file(hostnames: &[String]) -> Vec<String> {
    dedupe_hostnames(
        hostnames
            .iter()
            .filter(|host| requires_hosts_file_entry(host))
            .cloned(),
    )
}

pub fn requires_hosts_file_entry(host: &str) -> bool {
    !host.eq_ignore_ascii_case("localhost") && !host.to_ascii_lowercase().ends_with(".localhost")
}

pub fn apply_hosts_file_plan(plan: &HostsFilePlan) -> Result<ManagedHostsFile, String> {
    let changed = upsert_managed_hosts_file_block(
        &plan.path,
        &plan.backup_path,
        &plan.block_id,
        &plan.hosts,
    )?;
    Ok(ManagedHostsFile::from_plan(plan, changed))
}

pub fn ensure_hosts_file_backup(path: &Path, backup_path: &Path) -> Result<(), String> {
    backup_hosts_file_once(path, backup_path)
}

pub fn apply_hosts_file_plan_without_backup(
    plan: &HostsFilePlan,
) -> Result<ManagedHostsFile, String> {
    let changed =
        upsert_managed_hosts_file_block_without_backup(&plan.path, &plan.block_id, &plan.hosts)?;
    Ok(ManagedHostsFile::from_plan(plan, changed))
}

pub fn remove_hosts_file_block_without_backup(path: &Path, block_id: &str) -> Result<bool, String> {
    remove_managed_hosts_file_block_without_backup(path, block_id)
}

pub fn clean_hosts_file_without_backup(
    path: &Path,
    expected_blocks: usize,
) -> Result<HostsFileCleanOutcome, HostsFileCleanError> {
    with_hosts_file_lock(path, || {
        let current = read_hosts_file(path)?;
        let (next, removed_blocks) = remove_all_managed_hosts_blocks(&current)?;
        check_hosts_clean_count(expected_blocks, removed_blocks)?;
        if current == next {
            return Ok(HostsFileCleanOutcome {
                path: path.to_path_buf(),
                backup_path: PathBuf::new(),
                removed_blocks,
                changed: false,
            });
        }

        write_hosts_file_atomic(path, &next)?;
        Ok(HostsFileCleanOutcome {
            path: path.to_path_buf(),
            backup_path: PathBuf::new(),
            removed_blocks,
            changed: true,
        })
    })
}

pub fn plan_hosts_file_clean() -> Result<HostsFileCleanPlan, String> {
    let path = hosts_file_path();
    let backup_path = hosts_backup_path()?;
    let current = read_hosts_file(&path)?;
    let (_, block_count) = remove_all_managed_hosts_blocks(&current)?;
    Ok(HostsFileCleanPlan {
        path,
        backup_path,
        block_count,
    })
}

pub fn apply_hosts_file_clean_plan(
    plan: &HostsFileCleanPlan,
) -> Result<HostsFileCleanOutcome, HostsFileCleanError> {
    with_hosts_file_lock(&plan.path, || {
        let current = read_hosts_file(&plan.path)?;
        let (next, removed_blocks) = remove_all_managed_hosts_blocks(&current)?;
        check_hosts_clean_count(plan.block_count, removed_blocks)?;
        if current == next {
            return Ok(HostsFileCleanOutcome {
                path: plan.path.clone(),
                backup_path: plan.backup_path.clone(),
                removed_blocks,
                changed: false,
            });
        }

        backup_hosts_file_once(&plan.path, &plan.backup_path)?;
        write_hosts_file_atomic(&plan.path, &next)?;
        Ok(HostsFileCleanOutcome {
            path: plan.path.clone(),
            backup_path: plan.backup_path.clone(),
            removed_blocks,
            changed: true,
        })
    })
}

fn hosts_file_path() -> PathBuf {
    if let Ok(path) = std::env::var("LPM_HOSTS_FILE")
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }

    system_hosts_file_path()
}

pub fn system_hosts_file_path() -> PathBuf {
    #[cfg(windows)]
    {
        windows_hosts_file_path()
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

#[cfg(windows)]
fn windows_hosts_file_path() -> PathBuf {
    windows_directory()
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join(r"System32\drivers\etc\hosts")
}

/// The Windows directory, normally `C:\Windows`.
#[cfg(windows)]
fn windows_directory() -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    let mut buffer = vec![0u16; 260];
    loop {
        // SAFETY: `buffer` is valid writable UTF-16 storage and its length is
        // passed exactly as the Win32 API expects.
        let len = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
        if len == 0 {
            return None;
        }
        let len = len as usize;
        if len < buffer.len() {
            buffer.truncate(len);
            return Some(PathBuf::from(OsString::from_wide(&buffer)));
        }
        buffer.resize(len + 1, 0);
    }
}

fn managed_hosts_block_id(project_dir: &Path) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_LEASE_ID: AtomicU64 = AtomicU64::new(0);
    let sequence = NEXT_LEASE_ID.fetch_add(1, Ordering::Relaxed);
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let owner_pid = std::process::id();
    let owner = format!("{owner_pid}:{created_at}:{sequence}");
    let project_hash = crate::dlx::deterministic_hash(&project_dir.to_string_lossy());
    let lease_hash = crate::dlx::deterministic_hash(&owner);
    match crate::ports::process_identity_for_pid(owner_pid) {
        Some(identity) => format!(
            "project-{project_hash}-owner-{owner_pid}-{}-lease-{lease_hash}",
            crate::dlx::deterministic_hash(identity.as_str()),
        ),
        None => format!("project-{project_hash}-lease-{lease_hash}"),
    }
}

fn hosts_backup_path() -> Result<PathBuf, String> {
    let root = lpm_common::LpmRoot::from_env()
        .map_err(|err| format!("resolve LPM root for hosts backup: {err}"))?;
    Ok(root.root().join("hosts.bak"))
}

fn upsert_managed_hosts_file_block(
    path: &Path,
    backup_path: &Path,
    block_id: &str,
    hosts: &[String],
) -> Result<bool, String> {
    with_hosts_file_lock(path, || {
        let current = read_hosts_file(path)?;
        let reconciled = remove_stale_managed_hosts_blocks(&current)?;
        let next = upsert_managed_hosts_block(&reconciled, block_id, hosts)?;
        if current == next {
            return Ok(false);
        }
        backup_hosts_file_once(path, backup_path)?;
        write_hosts_file_atomic(path, &next)?;
        Ok(true)
    })
}

fn upsert_managed_hosts_file_block_without_backup(
    path: &Path,
    block_id: &str,
    hosts: &[String],
) -> Result<bool, String> {
    with_hosts_file_lock(path, || {
        let current = read_hosts_file(path)?;
        let reconciled = remove_stale_managed_hosts_blocks(&current)?;
        let next = upsert_managed_hosts_block(&reconciled, block_id, hosts)?;
        if current == next {
            return Ok(false);
        }
        write_hosts_file_atomic(path, &next)?;
        Ok(true)
    })
}

fn remove_managed_hosts_file_block(
    path: &Path,
    backup_path: &Path,
    block_id: &str,
) -> Result<bool, String> {
    with_hosts_file_lock(path, || {
        let current = read_hosts_file(path)?;
        let next = remove_managed_hosts_block(&current, block_id)?;
        if current == next {
            return Ok(false);
        }
        backup_hosts_file_once(path, backup_path)?;
        write_hosts_file_atomic(path, &next)?;
        Ok(true)
    })
}

fn remove_managed_hosts_file_block_without_backup(
    path: &Path,
    block_id: &str,
) -> Result<bool, String> {
    with_hosts_file_lock(path, || {
        let current = read_hosts_file(path)?;
        let next = remove_managed_hosts_block(&current, block_id)?;
        if current == next {
            return Ok(false);
        }
        write_hosts_file_atomic(path, &next)?;
        Ok(true)
    })
}

fn with_hosts_file_lock<T, E: From<String>>(
    path: &Path,
    operation: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let lock_path = hosts_file_lock_path(path)?;
    let _lock = lpm_common::acquire_single_file_exclusive_lock(&lock_path).map_err(|error| {
        format!(
            "lock hosts file {} with {}: {error}",
            path.display(),
            lock_path.display()
        )
    })?;
    operation()
}

fn hosts_file_lock_path(path: &Path) -> Result<PathBuf, String> {
    let stable_path = match path.canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            let parent = parent.canonicalize().map_err(|parent_error| {
                format!(
                    "resolve hosts file directory {}: {parent_error}",
                    parent.display()
                )
            })?;
            let file_name = path
                .file_name()
                .ok_or_else(|| format!("hosts file path {} has no file name", path.display()))?;
            parent.join(file_name)
        }
        Err(error) => {
            return Err(format!(
                "resolve hosts file path {}: {error}",
                path.display()
            ));
        }
    };
    let parent = stable_path.parent().ok_or_else(|| {
        format!(
            "resolved hosts file path {} has no parent",
            stable_path.display()
        )
    })?;
    let key = crate::dlx::deterministic_hash(&stable_path.to_string_lossy());
    Ok(parent.join(format!(".lpm-hosts-{key}.lock")))
}

fn read_hosts_file(path: &Path) -> Result<String, String> {
    match lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(content) => Ok(content),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => Ok(String::new()),
        Err(err) => Err(format!("read hosts file {}: {err}", path.display())),
    }
}

fn backup_hosts_file_once(path: &Path, backup_path: &Path) -> Result<(), String> {
    backup_hosts_file_once_with(path, backup_path, || {})
}

fn backup_hosts_file_once_with(
    path: &Path,
    backup_path: &Path,
    before_publish: impl FnOnce(),
) -> Result<(), String> {
    if existing_hosts_backup(backup_path)? {
        return Ok(());
    }
    let mut source = match std::fs::File::open(path) {
        Ok(source) => source,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "read hosts file {} for backup: {error}",
                path.display()
            ));
        }
    };
    let parent = backup_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("create {}: {error}", parent.display()))?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| format!("stage hosts backup in {}: {error}", parent.display()))?;
    std::io::copy(&mut source, staged.as_file_mut())
        .and_then(|_| staged.as_file().sync_all())
        .map_err(|error| format!("write hosts backup {}: {error}", backup_path.display()))?;
    before_publish();
    // Publish only complete backups, without following or replacing a racing destination.
    match staged.persist_noclobber(backup_path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            if existing_hosts_backup(backup_path)? {
                Ok(())
            } else {
                Err(format!(
                    "hosts backup {} changed during creation; retry",
                    backup_path.display()
                ))
            }
        }
        Err(error) => Err(format!(
            "publish hosts backup {}: {error}",
            backup_path.display()
        )),
    }
}

fn existing_hosts_backup(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(true),
        Ok(_) => Err(format!(
            "hosts backup {} must be a regular file, not a symbolic link or directory",
            path.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("inspect hosts backup {}: {error}", path.display())),
    }
}

fn resolve_hosts_write_target(path: &Path) -> Result<PathBuf, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => std::fs::canonicalize(path)
            .map_err(|err| format!("resolve hosts symlink {}: {err}", path.display())),
        Ok(_) => Ok(path.to_path_buf()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(path.to_path_buf()),
        Err(err) => Err(format!("inspect hosts file {}: {err}", path.display())),
    }
}

fn write_hosts_file_atomic(path: &Path, content: &str) -> Result<(), String> {
    let target = resolve_hosts_write_target(path)?;
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("create hosts file directory {}: {err}", parent.display()))?;
    }

    lpm_common::write_file_atomic(&target, content)
        .map_err(|err| format!("replace hosts file {}: {err}", target.display()))
}

fn strip_line_ending(raw_line: &str) -> &str {
    raw_line
        .strip_suffix("\r\n")
        .or_else(|| raw_line.strip_suffix('\n'))
        .unwrap_or(raw_line)
}

fn upsert_managed_hosts_block(
    content: &str,
    block_id: &str,
    hosts: &[String],
) -> Result<String, String> {
    let newline = preferred_newline(content);
    let without_existing = remove_managed_hosts_block(content, block_id)?;
    let block = render_managed_hosts_block(block_id, hosts, newline);
    if without_existing.is_empty() {
        return Ok(block);
    }
    let mut out = without_existing;
    if !out.ends_with('\n') {
        out.push_str(newline);
    }
    out.push_str(newline);
    out.push_str(&block);
    Ok(out)
}

fn remove_managed_hosts_block(content: &str, block_id: &str) -> Result<String, String> {
    validate_managed_hosts_blocks(content)?;
    let begin = managed_hosts_begin(block_id);
    let end = managed_hosts_end(block_id);
    let mut out: Vec<&str> = Vec::new();
    let mut in_block = false;
    for raw_line in content.split_inclusive('\n') {
        let line = strip_line_ending(raw_line);
        if line == begin {
            if out
                .last()
                .is_some_and(|previous| strip_line_ending(previous).is_empty())
            {
                out.pop();
            }
            in_block = true;
            continue;
        }
        if in_block {
            if line == end {
                in_block = false;
            }
            continue;
        }
        out.push(raw_line);
    }
    Ok(out.concat())
}

fn remove_all_managed_hosts_blocks(content: &str) -> Result<(String, usize), String> {
    validate_managed_hosts_blocks(content)?;
    let mut out: Vec<&str> = Vec::new();
    let mut in_block = None::<String>;
    let mut removed = 0usize;

    for raw_line in content.split_inclusive('\n') {
        let line = strip_line_ending(raw_line);
        if let Some(block_id) = in_block.as_deref() {
            if line == managed_hosts_end(block_id) {
                in_block = None;
            }
            continue;
        }

        if let Some(block_id) = parse_managed_hosts_begin(line) {
            if out
                .last()
                .is_some_and(|previous| strip_line_ending(previous).is_empty())
            {
                out.pop();
            }
            in_block = Some(block_id.to_string());
            removed += 1;
            continue;
        }

        out.push(raw_line);
    }

    if let Some(block_id) = in_block {
        return Err(format!(
            "hosts file contains unterminated LPM managed block `{block_id}`"
        ));
    }

    Ok((out.concat(), removed))
}

fn remove_stale_managed_hosts_blocks(content: &str) -> Result<String, String> {
    remove_stale_managed_hosts_blocks_with(content, crate::ports::process_identity_for_pid)
}

fn remove_stale_managed_hosts_blocks_with(
    content: &str,
    mut process_identity: impl FnMut(u32) -> Option<crate::ports::ProcessIdentity>,
) -> Result<String, String> {
    validate_managed_hosts_blocks(content)?;
    let mut out = Vec::new();
    let mut managed_block = None::<(&str, bool)>;

    for raw_line in content.split_inclusive('\n') {
        let line = strip_line_ending(raw_line);
        if let Some((block_id, stale)) = managed_block {
            if line == managed_hosts_end(block_id) {
                if !stale {
                    out.push(raw_line);
                }
                managed_block = None;
            } else if !stale {
                out.push(raw_line);
            }
            continue;
        }

        let Some(block_id) = parse_managed_hosts_begin(line) else {
            out.push(raw_line);
            continue;
        };
        let stale = parse_managed_hosts_owner(block_id).is_some_and(|(pid, expected_identity)| {
            process_identity(pid).is_none_or(|identity| {
                crate::dlx::deterministic_hash(identity.as_str()) != expected_identity
            })
        });
        if !stale {
            out.push(raw_line);
        } else if out
            .last()
            .is_some_and(|previous| strip_line_ending(previous).is_empty())
        {
            out.pop();
        }
        managed_block = Some((block_id, stale));
    }

    if let Some((block_id, _)) = managed_block {
        return Err(format!(
            "hosts file contains unterminated LPM managed block `{block_id}`"
        ));
    }

    Ok(out.concat())
}

fn parse_managed_hosts_owner(block_id: &str) -> Option<(u32, &str)> {
    let (_, owner_and_lease) = block_id.split_once("-owner-")?;
    let (owner, _) = owner_and_lease.rsplit_once("-lease-")?;
    let (pid, identity) = owner.split_once('-')?;
    Some((pid.parse().ok()?, identity))
}

fn render_managed_hosts_block(block_id: &str, hosts: &[String], newline: &str) -> String {
    let hosts = dedupe_hostnames(hosts.iter().cloned());
    let mut out = String::new();
    out.push_str(&managed_hosts_begin(block_id));
    out.push_str(newline);
    for host in hosts {
        out.push_str("127.0.0.1 ");
        out.push_str(&host);
        out.push_str(newline);
    }
    out.push_str(&managed_hosts_end(block_id));
    out.push_str(newline);
    out
}

fn preferred_newline(content: &str) -> &'static str {
    match content.find('\n') {
        Some(idx) if idx > 0 && content.as_bytes()[idx - 1] == b'\r' => "\r\n",
        _ => "\n",
    }
}

fn managed_hosts_begin(block_id: &str) -> String {
    format!("# >>> lpm:{block_id} >>>")
}

fn managed_hosts_end(block_id: &str) -> String {
    format!("# <<< lpm:{block_id} <<<")
}

fn validate_managed_hosts_blocks(content: &str) -> Result<(), String> {
    let mut current = None;
    for line in content.lines() {
        if let Some(block) = parse_managed_hosts_begin(line) {
            if current.is_some() {
                return Err(format!(
                    "hosts file contains nested LPM managed block `{block}`"
                ));
            }
            current = Some(block);
        } else if let Some(block) = line
            .strip_prefix("# <<< lpm:")
            .and_then(|line| line.strip_suffix(" <<<"))
        {
            if current != Some(block) {
                return Err(format!(
                    "hosts file contains unmatched LPM managed end marker `{block}`"
                ));
            }
            current = None;
        }
    }
    if let Some(block) = current {
        return Err(format!(
            "hosts file contains unterminated LPM managed block `{block}`"
        ));
    }
    Ok(())
}

fn parse_managed_hosts_begin(line: &str) -> Option<&str> {
    let block_id = line
        .strip_prefix("# >>> lpm:")?
        .strip_suffix(" >>>")?
        .trim();
    (!block_id.is_empty()).then_some(block_id)
}

/// Build route registrations for `lpm.json` services using verified child endpoints.
pub fn plan_multi_service_routes(
    config: &LpmJsonConfig,
    final_targets: &HashMap<String, LocalTarget>,
) -> Result<LocalDomainRoutePlan, String> {
    let mut routes = Vec::new();

    let mut service_names: Vec<&String> = config.services.keys().collect();
    service_names.sort();
    for service_name in service_names {
        let service = &config.services[service_name];
        let Some(host) = service.host.as_ref() else {
            continue;
        };
        let Some(upstream) = final_targets.get(service_name) else {
            return Err(format!(
                "service `{service_name}` declares host `{host}` but has no verified child endpoint"
            ));
        };
        routes.push(LocalDomainRoute {
            host: host.clone(),
            upstream: upstream.clone(),
            service: Some(service_name.clone()),
        });
    }

    if let Some(proxy_host) = config.proxy.as_ref().and_then(|proxy| proxy.host.as_ref()) {
        let service_name = primary_proxy_service(config)?;
        let Some(upstream) = final_targets.get(service_name) else {
            return Err(format!(
                "proxy.host `{proxy_host}` targets service `{service_name}` but that service has no verified child endpoint"
            ));
        };
        routes.push(LocalDomainRoute {
            host: proxy_host.clone(),
            upstream: upstream.clone(),
            service: Some(service_name.to_string()),
        });
    }

    Ok(LocalDomainRoutePlan {
        extra_hostnames: route_hostnames(&routes),
        routes,
    })
}

/// Build the top-level proxy route for single-script `lpm dev`.
pub fn plan_single_service_route(
    config: &LpmJsonConfig,
    upstream: LocalTarget,
) -> Option<LocalDomainRoutePlan> {
    let proxy_host = config.proxy.as_ref()?.host.as_ref()?;
    let routes = vec![LocalDomainRoute {
        host: proxy_host.clone(),
        upstream,
        service: None,
    }];
    Some(LocalDomainRoutePlan {
        extra_hostnames: route_hostnames(&routes),
        routes,
    })
}

fn primary_proxy_service(config: &LpmJsonConfig) -> Result<&str, String> {
    if config.services.is_empty() {
        return Err("proxy.host requires a service target".to_string());
    }

    let mut primary = config
        .services
        .iter()
        .filter(|(_, service)| service.primary)
        .map(|(name, _)| name.as_str());
    if let Some(name) = primary.next() {
        if primary.next().is_some() {
            return Err("proxy.host requires exactly one primary service".to_string());
        }
        return Ok(name);
    }

    if config.services.len() == 1 {
        return config
            .services
            .keys()
            .next()
            .map(|name| name.as_str())
            .ok_or_else(|| "proxy.host requires a service target".to_string());
    }

    Err("proxy.host with multiple services requires one service marked primary".to_string())
}

fn route_hostnames(routes: &[LocalDomainRoute]) -> Vec<String> {
    dedupe_hostnames(routes.iter().map(|route| route.host.clone()))
}

fn dedupe_hostnames(hosts: impl IntoIterator<Item = String>) -> Vec<String> {
    let iterator = hosts.into_iter();
    let (lower, _) = iterator.size_hint();
    let mut seen = HashSet::with_capacity(lower);
    let mut hostnames = Vec::with_capacity(lower);
    for host in iterator {
        if seen.insert(host.clone()) {
            hostnames.push(host);
        }
    }
    hostnames
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lpm_json::{LpmJsonConfig, ProxyConfig, ServiceConfig};

    #[test]
    fn plan_multi_service_routes_preserves_the_verified_child_endpoint() {
        let config = LpmJsonConfig {
            services: HashMap::from([(
                "web".to_string(),
                ServiceConfig {
                    command: "next dev".to_string(),
                    port: Some(3000),
                    host: Some("web.app.localhost".to_string()),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let upstream =
            LocalTarget::loopback(lpm_common::LocalScheme::Http, 3001).with_base_path("/app/");
        let final_targets = HashMap::from([("web".to_string(), upstream.clone())]);

        let plan = plan_multi_service_routes(&config, &final_targets).unwrap();

        assert_eq!(
            plan.routes,
            vec![LocalDomainRoute {
                host: "web.app.localhost".to_string(),
                upstream,
                service: Some("web".to_string()),
            }]
        );
        assert_eq!(plan.extra_hostnames, vec!["web.app.localhost"]);
    }

    #[test]
    fn plan_multi_service_routes_errors_when_host_service_has_no_verified_endpoint() {
        let config = LpmJsonConfig {
            services: HashMap::from([(
                "web".to_string(),
                ServiceConfig {
                    command: "next dev".to_string(),
                    port: Some(3000),
                    host: Some("web.app.localhost".to_string()),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };

        let err = plan_multi_service_routes(&config, &HashMap::new()).unwrap_err();

        assert!(err.contains("web"), "got {err}");
        assert!(err.contains("verified child endpoint"), "got {err}");
    }

    #[test]
    fn plan_multi_service_routes_maps_proxy_host_to_primary_service() {
        let config = LpmJsonConfig {
            proxy: Some(ProxyConfig {
                host: Some("app.localhost".to_string()),
                ..Default::default()
            }),
            services: HashMap::from([
                (
                    "api".to_string(),
                    ServiceConfig {
                        command: "node api.js".to_string(),
                        port: Some(4000),
                        ..Default::default()
                    },
                ),
                (
                    "web".to_string(),
                    ServiceConfig {
                        command: "next dev".to_string(),
                        port: Some(3000),
                        primary: true,
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };
        let web_target = LocalTarget::loopback(lpm_common::LocalScheme::Http, 3001);
        let final_targets = HashMap::from([
            ("web".to_string(), web_target.clone()),
            (
                "api".to_string(),
                LocalTarget::loopback(lpm_common::LocalScheme::Http, 4000),
            ),
        ]);

        let plan = plan_multi_service_routes(&config, &final_targets).unwrap();

        assert_eq!(
            plan.routes,
            vec![LocalDomainRoute {
                host: "app.localhost".to_string(),
                upstream: web_target,
                service: Some("web".to_string()),
            }]
        );
    }

    #[test]
    fn plan_multi_service_routes_rejects_ambiguous_proxy_host_target() {
        let config = LpmJsonConfig {
            proxy: Some(ProxyConfig {
                host: Some("app.localhost".to_string()),
                ..Default::default()
            }),
            services: HashMap::from([
                (
                    "api".to_string(),
                    ServiceConfig {
                        command: "node api.js".to_string(),
                        port: Some(4000),
                        ..Default::default()
                    },
                ),
                (
                    "web".to_string(),
                    ServiceConfig {
                        command: "next dev".to_string(),
                        port: Some(3000),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };

        let err = plan_multi_service_routes(&config, &HashMap::new()).unwrap_err();

        assert!(err.contains("primary"), "got {err}");
    }

    #[test]
    fn plan_multi_service_routes_rejects_proxy_host_without_services() {
        let config = LpmJsonConfig {
            proxy: Some(ProxyConfig {
                host: Some("app.localhost".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let err = plan_multi_service_routes(&config, &HashMap::new()).unwrap_err();

        assert!(err.contains("service target"), "got {err}");
    }

    #[test]
    fn plan_single_service_route_uses_proxy_host() {
        let config = LpmJsonConfig {
            proxy: Some(ProxyConfig {
                host: Some("app.localhost".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let upstream = LocalTarget::loopback(lpm_common::LocalScheme::Http, 5173);
        let plan = plan_single_service_route(&config, upstream.clone()).unwrap();

        assert_eq!(
            plan.routes,
            vec![LocalDomainRoute {
                host: "app.localhost".to_string(),
                upstream,
                service: None,
            }]
        );
        assert_eq!(plan.extra_hostnames, vec!["app.localhost"]);
    }

    #[test]
    fn configured_hostnames_returns_services_then_proxy_without_duplicates() {
        let config = LpmJsonConfig {
            proxy: Some(ProxyConfig {
                host: Some("app.localhost".to_string()),
                ..Default::default()
            }),
            services: HashMap::from([
                (
                    "web".to_string(),
                    ServiceConfig {
                        command: "next dev".to_string(),
                        port: Some(3000),
                        host: Some("app.localhost".to_string()),
                        ..Default::default()
                    },
                ),
                (
                    "api".to_string(),
                    ServiceConfig {
                        command: "node api.js".to_string(),
                        port: Some(4000),
                        host: Some("api.localhost".to_string()),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };

        assert_eq!(
            configured_hostnames(&config),
            vec!["api.localhost", "app.localhost"]
        );
    }

    #[test]
    fn hostnames_requiring_hosts_file_skips_localhost_tld_only() {
        let hosts = vec![
            "app.localhost".to_string(),
            "api.test".to_string(),
            "api.test".to_string(),
            "db.home.arpa".to_string(),
        ];

        assert_eq!(
            hostnames_requiring_hosts_file(&hosts),
            vec!["api.test", "db.home.arpa"]
        );
    }

    #[test]
    fn upsert_managed_hosts_block_replaces_existing_project_block() {
        let content = "127.0.0.1 localhost\n\n# >>> lpm:project-abc >>>\n127.0.0.1 old.test\n# <<< lpm:project-abc <<<\n\n10.0.0.1 router\n";

        let next = upsert_managed_hosts_block(
            content,
            "project-abc",
            &["api.test".to_string(), "web.test".to_string()],
        )
        .unwrap();

        assert!(!next.contains("old.test"));
        assert!(next.contains("127.0.0.1 localhost"));
        assert!(next.contains("10.0.0.1 router"));
        assert!(next.contains("# >>> lpm:project-abc >>>"));
        assert!(next.contains("127.0.0.1 api.test"));
        assert!(next.contains("127.0.0.1 web.test"));
        assert!(next.contains("# <<< lpm:project-abc <<<"));
    }

    #[test]
    fn remove_managed_hosts_block_preserves_unmanaged_lines() {
        let content = "127.0.0.1 localhost\n# >>> lpm:project-abc >>>\n127.0.0.1 api.test\n# <<< lpm:project-abc <<<\n10.0.0.1 router\n";

        let next = remove_managed_hosts_block(content, "project-abc").unwrap();

        assert_eq!(next, "127.0.0.1 localhost\n10.0.0.1 router\n");
    }

    #[test]
    fn remove_all_managed_hosts_blocks_preserves_unmanaged_lines() {
        let content = "127.0.0.1 localhost\n\n# >>> lpm:project-abc >>>\n127.0.0.1 api.test\n# <<< lpm:project-abc <<<\n\n10.0.0.1 router\n# >>> lpm:project-def >>>\n127.0.0.1 web.test\n# <<< lpm:project-def <<<\n";

        let (next, removed) = remove_all_managed_hosts_blocks(content).unwrap();

        assert_eq!(removed, 2);
        assert_eq!(next, "127.0.0.1 localhost\n\n10.0.0.1 router\n");
    }

    #[test]
    fn remove_all_managed_hosts_blocks_rejects_unterminated_lpm_block() {
        let content = "127.0.0.1 localhost\n# >>> lpm:project-abc >>>\n127.0.0.1 api.test\n";

        let err = remove_all_managed_hosts_blocks(content).unwrap_err();

        assert!(err.contains("unterminated LPM managed block"), "got {err}");
    }

    #[test]
    fn upsert_managed_hosts_block_preserves_crlf_hosts_file_style() {
        let content = "127.0.0.1 localhost\r\n";

        let next =
            upsert_managed_hosts_block(content, "project-abc", &["api.test".to_string()]).unwrap();

        assert!(next.contains("127.0.0.1 localhost\r\n\r\n"));
        assert!(next.contains("# >>> lpm:project-abc >>>\r\n"));
        assert!(next.contains("127.0.0.1 api.test\r\n"));
        assert!(next.ends_with("# <<< lpm:project-abc <<<\r\n"));
    }

    #[test]
    fn apply_hosts_file_plan_writes_and_release_removes_project_block() {
        let dir = tempfile::tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        let backup_path = dir.path().join("hosts.bak");
        std::fs::write(&hosts_path, "127.0.0.1 localhost\n").unwrap();
        let plan = HostsFilePlan {
            path: hosts_path.clone(),
            backup_path: backup_path.clone(),
            block_id: "project-abc".to_string(),
            hosts: vec!["api.test".to_string()],
        };

        let lease = apply_hosts_file_plan(&plan).unwrap();
        assert!(lease.changed());
        let content = std::fs::read_to_string(&hosts_path).unwrap();
        assert!(content.contains("127.0.0.1 api.test"));

        assert!(lease.release().unwrap());
        let content = std::fs::read_to_string(&hosts_path).unwrap();
        assert_eq!(content, "127.0.0.1 localhost\n");
        let backup = std::fs::read_to_string(&backup_path).unwrap();
        assert_eq!(backup, "127.0.0.1 localhost\n");
    }

    #[test]
    fn applying_a_hosts_lease_removes_a_dead_owner_block() {
        let dir = tempfile::tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        let stale_block_id = "project-abc-owner-4294967294-deadbeef-lease-old";
        std::fs::write(
            &hosts_path,
            render_managed_hosts_block(stale_block_id, &["stale.test".to_string()], "\n"),
        )
        .unwrap();
        let plan = HostsFilePlan {
            path: hosts_path.clone(),
            backup_path: dir.path().join("hosts.bak"),
            block_id: "project-current".to_string(),
            hosts: vec!["current.test".to_string()],
        };

        let lease = apply_hosts_file_plan(&plan).unwrap();

        let content = std::fs::read_to_string(&hosts_path).unwrap();
        assert!(!content.contains(stale_block_id), "got {content}");
        assert!(content.contains("127.0.0.1 current.test"));
        lease.release().unwrap();
    }

    #[test]
    fn identical_hosts_file_leases_keep_the_block_until_every_owner_releases() {
        let dir = tempfile::tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        let plan_for_runtime = || HostsFilePlan {
            path: hosts_path.clone(),
            backup_path: dir.path().join("hosts.bak"),
            block_id: managed_hosts_block_id(dir.path()),
            hosts: vec!["api.test".to_string()],
        };

        let first = apply_hosts_file_plan(&plan_for_runtime()).unwrap();
        let second = apply_hosts_file_plan(&plan_for_runtime()).unwrap();
        first.release().unwrap();

        assert!(
            std::fs::read_to_string(&hosts_path)
                .unwrap()
                .contains("127.0.0.1 api.test"),
            "one runtime removed the hosts entry still owned by another runtime"
        );

        second.release().unwrap();
        assert!(
            !std::fs::read_to_string(&hosts_path)
                .unwrap()
                .contains("127.0.0.1 api.test")
        );
    }

    #[test]
    fn hosts_file_mutations_wait_for_the_active_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        std::fs::write(&hosts_path, "127.0.0.1 localhost\n").unwrap();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let lock_path = hosts_path.clone();
        let lock_holder = std::thread::spawn(move || {
            with_hosts_file_lock(&lock_path, || {
                locked_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok::<(), String>(())
            })
            .unwrap();
        });
        locked_rx.recv().unwrap();

        let (completed_tx, completed_rx) = std::sync::mpsc::channel();
        let update_path = hosts_path;
        let updater = std::thread::spawn(move || {
            let result = upsert_managed_hosts_file_block_without_backup(
                &update_path,
                "project-def",
                &["web.test".to_string()],
            );
            completed_tx.send(result).unwrap();
        });

        assert!(
            completed_rx
                .recv_timeout(std::time::Duration::from_millis(100))
                .is_err(),
            "a second hosts-file mutation entered before the first transaction released"
        );
        release_tx.send(()).unwrap();
        assert!(
            completed_rx
                .recv_timeout(std::time::Duration::from_secs(1))
                .unwrap()
                .unwrap()
        );
        lock_holder.join().unwrap();
        updater.join().unwrap();
    }

    #[test]
    fn apply_hosts_file_plan_without_backup_writes_only_target_file() {
        let dir = tempfile::tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        let backup_path = dir.path().join("hosts.bak");
        std::fs::write(&hosts_path, "127.0.0.1 localhost\n").unwrap();
        let plan = HostsFilePlan {
            path: hosts_path.clone(),
            backup_path: backup_path.clone(),
            block_id: "project-abc".to_string(),
            hosts: vec!["api.test".to_string()],
        };

        let lease = apply_hosts_file_plan_without_backup(&plan).unwrap();

        assert!(lease.changed());
        let content = std::fs::read_to_string(&hosts_path).unwrap();
        assert!(content.contains("127.0.0.1 api.test"));
        assert!(!backup_path.exists());
    }

    #[test]
    fn remove_hosts_file_block_without_backup_removes_target_block_only() {
        let dir = tempfile::tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        let content = "127.0.0.1 localhost\n# >>> lpm:project-abc >>>\n127.0.0.1 api.test\n# <<< lpm:project-abc <<<\n";
        std::fs::write(&hosts_path, content).unwrap();

        let changed = remove_hosts_file_block_without_backup(&hosts_path, "project-abc").unwrap();

        assert!(changed);
        assert_eq!(
            std::fs::read_to_string(&hosts_path).unwrap(),
            "127.0.0.1 localhost\n"
        );
    }

    #[test]
    fn apply_hosts_file_clean_plan_removes_all_lpm_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        let backup_path = dir.path().join("hosts.bak");
        let original = "127.0.0.1 localhost\n# >>> lpm:project-abc >>>\n127.0.0.1 api.test\n# <<< lpm:project-abc <<<\n10.0.0.1 router\n# >>> lpm:project-def >>>\n127.0.0.1 web.test\n# <<< lpm:project-def <<<\n";
        std::fs::write(&hosts_path, original).unwrap();
        let plan = HostsFileCleanPlan {
            path: hosts_path.clone(),
            backup_path: backup_path.clone(),
            block_count: 2,
        };

        let outcome = apply_hosts_file_clean_plan(&plan).unwrap();

        assert!(outcome.changed);
        assert_eq!(outcome.removed_blocks, 2);
        let content = std::fs::read_to_string(&hosts_path).unwrap();
        assert_eq!(content, "127.0.0.1 localhost\n10.0.0.1 router\n");
        let backup = std::fs::read_to_string(&backup_path).unwrap();
        assert_eq!(backup, original);
    }

    #[test]
    fn clean_hosts_file_without_backup_removes_blocks_without_creating_backup() {
        let dir = tempfile::tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        let backup_path = dir.path().join("hosts.bak");
        let original = "127.0.0.1 localhost\n# >>> lpm:project-abc >>>\n127.0.0.1 api.test\n# <<< lpm:project-abc <<<\n";
        std::fs::write(&hosts_path, original).unwrap();

        let outcome = clean_hosts_file_without_backup(&hosts_path, 1).unwrap();

        assert!(outcome.changed);
        assert_eq!(outcome.removed_blocks, 1);
        assert_eq!(
            std::fs::read_to_string(&hosts_path).unwrap(),
            "127.0.0.1 localhost\n"
        );
        assert!(!backup_path.exists());
    }
    #[test]
    fn hosts_backup_preserves_a_concurrently_created_backup() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        let backup = dir.path().join("hosts.bak");
        std::fs::write(&hosts, "current hosts").unwrap();
        backup_hosts_file_once_with(&hosts, &backup, || {
            std::fs::write(&backup, "first backup").unwrap();
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "first backup");
    }

    #[test]
    fn hosts_upsert_and_remove_preserve_mixed_line_endings_and_trailing_blank_lines() {
        let original = "127.0.0.1 localhost\n10.0.0.1 windows-box\r\n192.168.1.1 router\n\n\n";
        let hosts = vec!["app.test".to_string()];

        let updated = upsert_managed_hosts_block(original, "proj-1", &hosts).unwrap();
        assert!(
            updated.starts_with(original),
            "existing mixed LF/CRLF lines and trailing blank lines must stay verbatim: {updated:?}"
        );
        // New managed lines follow the first line's LF ending, not the single CRLF line.
        assert!(
            updated.contains("# >>> lpm:proj-1 >>>\n127.0.0.1 app.test\n# <<< lpm:proj-1 <<<\n"),
            "managed block should use LF based on first line: {updated:?}"
        );

        let restored = remove_managed_hosts_block(&updated, "proj-1").unwrap();
        assert_eq!(
            restored, original,
            "removing managed block must restore exact trailing blank lines and endings"
        );

        // Second cycle must remain idempotent without consuming blank lines.
        let updated_again = upsert_managed_hosts_block(&restored, "proj-1", &hosts).unwrap();
        let restored_again = remove_managed_hosts_block(&updated_again, "proj-1").unwrap();
        assert_eq!(restored_again, original);
    }

    #[test]
    fn hosts_upsert_and_remove_preserve_pure_newline_hosts_files() {
        let hosts = vec!["app.test".to_string()];

        for original in ["", "\n", "\n\n", "\r\n", "\r\n\r\n"] {
            let updated = upsert_managed_hosts_block(original, "proj-1", &hosts).unwrap();
            let restored = remove_managed_hosts_block(&updated, "proj-1").unwrap();
            assert_eq!(
                restored, original,
                "pure-newline hosts file {original:?} must round-trip cleanly (updated: {updated:?})"
            );

            let updated_again = upsert_managed_hosts_block(&restored, "proj-1", &hosts).unwrap();
            let restored_again = remove_managed_hosts_block(&updated_again, "proj-1").unwrap();
            assert_eq!(restored_again, original);
        }
    }

    #[cfg(windows)]
    #[test]
    fn the_system_hosts_file_is_the_one_under_the_system_directory() {
        let hosts = system_hosts_file_path();
        assert!(hosts.is_file(), "{}", hosts.display());
        let expected = lpm_common::platform::windows_system_directory()
            .unwrap()
            .join(r"drivers\etc\hosts");
        assert!(
            hosts.as_os_str().eq_ignore_ascii_case(expected.as_os_str()),
            "{} is not {}",
            hosts.display(),
            expected.display(),
        );
    }

    #[cfg(unix)]
    #[test]
    fn hosts_clean_updates_symlink_target_without_replacing_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real-hosts");
        let link = dir.path().join("hosts");
        std::fs::write(
            &real,
            "127.0.0.1 localhost\n\n# >>> lpm:proj-1 >>>\n127.0.0.1 app.test\n# <<< lpm:proj-1 <<<\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let outcome = clean_hosts_file_without_backup(&link, 1).unwrap();
        assert!(outcome.changed);
        assert_eq!(outcome.removed_blocks, 1);
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "hosts symlink must remain a symlink after cleaning"
        );
        let real_contents = std::fs::read_to_string(&real).unwrap();
        assert!(
            !real_contents.contains("lpm:proj-1"),
            "symlink target must have LPM managed block removed: {real_contents:?}"
        );
    }
}
