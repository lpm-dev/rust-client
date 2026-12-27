//! Per-directory capabilities for explicitly approved Windows filesystem access.

use super::*;

mod walk;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::Security::{
    CopySid, DeriveCapabilitySidsFromName, GetKernelObjectSecurity, GetLengthSid,
    GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetTokenInformation,
    SE_DACL_AUTO_INHERIT_REQ, SE_DACL_AUTO_INHERITED, SE_DACL_PROTECTED,
    SECURITY_DESCRIPTOR_CONTROL, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_TRAVERSE, GetFileInformationByHandle, READ_CONTROL, SYNCHRONIZE,
    WRITE_DAC,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub(super) const METADATA_ACCESS: u32 = FILE_READ_ATTRIBUTES | FILE_TRAVERSE;
/// What a granted tree gives a link inside it, on the link itself: its
/// attributes, and a handle to read where it leads, as resolving a real
/// path takes. What the link leads to is granted, or not, on its own.
pub(super) const LINK_ACCESS: u32 = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
/// Listing a directory, and nothing inside it, granted for a run without
/// inheritance: a workspace directory whose entries are granted one by one.
pub(super) const LIST_ACCESS: u32 =
    FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE;
const TOOL_ACCESS: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

/// The approved access to one directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// Metadata and traversal of this directory only, without directory enumeration.
    Metadata,
    /// Read and execute this tool tree, without following links or granting writes.
    ToolReadExecute,
}

impl Permission {
    fn mask(self) -> u32 {
        match self {
            Self::Metadata => METADATA_ACCESS,
            Self::ToolReadExecute => TOOL_ACCESS,
        }
    }

    fn inheritance(self) -> u32 {
        match self {
            Self::Metadata => 0,
            Self::ToolReadExecute => OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    volume: u32,
    index: u64,
}

/// A directory grant shown before setup changes permissions.
#[derive(Debug, Serialize)]
pub struct Grant {
    /// Canonical directory path.
    pub path: PathBuf,
    /// Access approved by this grant.
    pub permission: Permission,
    /// Whether the root currently carries the expected capability grant.
    pub configured: bool,
    /// For a tool tree whose root carries its grant: whether a link inside
    /// lacks the capability's [`LINK_ACCESS`], as an approval by an earlier
    /// release, which skipped links, leaves it, so the tree needs applying
    /// again. Such a tree isn't [`configured`](Self::configured).
    pub links_need_apply: bool,
    #[serde(skip)]
    identity: Identity,
    #[serde(skip)]
    capability_name: String,
}

/// A preview bound to a specific Windows user and directory identities.
#[derive(Debug, Serialize)]
pub struct Plan {
    /// User whose unelevated sandbox processes can use these grants.
    pub user_sid: String,
    /// Exact directory permissions requested by the setup command.
    pub grants: Vec<Grant>,
}

pub(super) struct CapabilitySid(Vec<u32>);

impl CapabilitySid {
    pub(super) fn raw(&self) -> PSID {
        self.0.as_ptr() as PSID
    }
}

fn failure(reason: impl Into<String>) -> AppContainerError {
    AppContainerError::Setup {
        reason: reason.into(),
    }
}

fn last_error(operation: &str) -> AppContainerError {
    failure(format!("{operation}: {}", std::io::Error::last_os_error()))
}

fn process_token() -> Result<HandleGuard, AppContainerError> {
    let mut token = ptr::null_mut();
    // SAFETY: the pseudo process handle is valid and the out parameter is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error("read the Windows user token"));
    }
    Ok(HandleGuard(token))
}

/// Return the Windows user SID without reading credentials or environment variables.
pub fn current_user_sid() -> Result<String, AppContainerError> {
    let token = process_token()?;
    let mut length = 0;
    // SAFETY: the first call requests the required buffer length only.
    unsafe { GetTokenInformation(token.as_raw(), TokenUser, ptr::null_mut(), 0, &mut length) };
    if length == 0 {
        return Err(last_error("size the Windows user identity"));
    }
    let mut buffer = vec![0usize; (length as usize).div_ceil(std::mem::size_of::<usize>())];
    // SAFETY: the aligned buffer has at least `length` bytes and the token remains open.
    if unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    } == 0
    {
        return Err(last_error("read the Windows user identity"));
    }
    // SAFETY: a successful TokenUser query initializes the TOKEN_USER header.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    sid_string(user.User.Sid)
}

fn sid_string(sid: PSID) -> Result<String, AppContainerError> {
    let mut text = ptr::null_mut();
    // SAFETY: the SID is valid and the API returns a LocalFree-owned terminated string.
    if unsafe {
        windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(sid, &mut text)
    } == 0
    {
        return Err(last_error("format the Windows user identity"));
    }
    let _text = LocalAllocGuard(text.cast());
    let mut length = 0;
    // SAFETY: ConvertSidToStringSidW returns a NUL-terminated UTF-16 string.
    unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
    }
    // SAFETY: `length` is the valid initialized string length.
    Ok(String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(text, length)
    }))
}

fn normalize_user_sid(value: &str) -> Result<String, AppContainerError> {
    let mut sid = ptr::null_mut();
    let wide = str_to_wide_with_nul(value);
    if value.contains('\0') {
        return Err(failure("the target user SID contains NUL"));
    }
    // SAFETY: the terminated string and initialized out parameter live through the call.
    if unsafe {
        windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW(wide.as_ptr(), &mut sid)
    } == 0
    {
        return Err(failure(
            "invalid target user SID; copy user_sid from the unelevated preview",
        ));
    }
    let sid = SidGuard(sid);
    sid_string(sid.0)
}

/// Whether the current process has an elevated Windows token.
pub fn is_elevated() -> Result<bool, AppContainerError> {
    let token = process_token()?;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut length = 0;
    // SAFETY: elevation is a correctly sized writable TOKEN_ELEVATION record.
    if unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenElevation,
            ptr::addr_of_mut!(elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut length,
        )
    } == 0
    {
        return Err(last_error("read the Windows elevation state"));
    }
    Ok(elevation.TokenIsElevated != 0)
}

fn capability_sid(name: &str) -> Result<CapabilitySid, AppContainerError> {
    struct AllocatedSids {
        data: *mut PSID,
        count: u32,
    }
    impl Drop for AllocatedSids {
        fn drop(&mut self) {
            if self.data.is_null() {
                return;
            }
            // SAFETY: the API allocates the array and each SID with LocalAlloc.
            unsafe {
                for index in 0..self.count as usize {
                    LocalFree(*self.data.add(index) as HLOCAL);
                }
                LocalFree(self.data.cast());
            }
        }
    }
    let mut groups = AllocatedSids {
        data: ptr::null_mut(),
        count: 0,
    };
    let mut capabilities = AllocatedSids {
        data: ptr::null_mut(),
        count: 0,
    };
    let wide = str_to_wide_with_nul(name);
    // SAFETY: all out parameters are initialized and owned by their cleanup guards.
    if unsafe {
        DeriveCapabilitySidsFromName(
            wide.as_ptr(),
            &mut groups.data,
            &mut groups.count,
            &mut capabilities.data,
            &mut capabilities.count,
        )
    } == 0
    {
        return Err(last_error("derive a sandbox filesystem capability"));
    }
    if capabilities.count != 1 || capabilities.data.is_null() {
        return Err(failure(
            "Windows returned an unexpected filesystem capability",
        ));
    }
    // SAFETY: the successful API call returned one valid SID.
    let raw = unsafe { *capabilities.data };
    let length = unsafe { GetLengthSid(raw) };
    let mut copy = vec![0u32; (length as usize).div_ceil(4)];
    // SAFETY: the aligned destination can hold the complete SID.
    if unsafe { CopySid(length, copy.as_mut_ptr().cast(), raw) } == 0 {
        return Err(last_error("copy a sandbox filesystem capability"));
    }
    Ok(CapabilitySid(copy))
}

fn open_permissions(
    path: &Path,
    write: bool,
) -> Result<(HandleGuard, Identity), AppContainerError> {
    open_object_permissions(path, write, false)?.ok_or_else(|| {
        AppContainerError::ReparsePointRoot {
            path: path.to_path_buf(),
        }
    })
}

/// Opens `path` for its permissions without following its final component;
/// `None` when it is a link and `link` says it isn't, or the other way
/// round.
fn open_object_permissions(
    path: &Path,
    write: bool,
    link: bool,
) -> Result<Option<(HandleGuard, Identity)>, AppContainerError> {
    let path_wide = to_wide_with_nul(path.as_os_str());
    // SAFETY: no handle is inherited; the final component is opened without following links.
    let raw = unsafe {
        CreateFileW(
            path_wide.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES | if write { WRITE_DAC } else { 0 },
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        let path = path.to_path_buf();
        let win32_error = unsafe { GetLastError() };
        return Err(if write {
            AppContainerError::WriteDacl { path, win32_error }
        } else {
            AppContainerError::ReadDacl { path, win32_error }
        });
    }
    let handle = HandleGuard(raw);
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file handle is live and `info` is a correctly sized output record.
    if unsafe { GetFileInformationByHandle(raw, &mut info) } == 0 {
        return Err(last_error("inspect a sandbox permission target"));
    }
    if opened_link(raw, info.dwFileAttributes) != link {
        return Ok(None);
    }
    Ok(Some((
        handle,
        Identity {
            volume: info.dwVolumeSerialNumber,
            index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        },
    )))
}

/// Whether `path`, a link, gives `sid` `mask` on the link itself.
#[cfg(test)]
pub(super) fn link_grants(path: &Path, sid: PSID, mask: u32) -> bool {
    match open_object_permissions(path, false, true) {
        Ok(Some((handle, _))) => has_grant(&handle, path, sid, mask, 0).unwrap_or(false),
        _ => false,
    }
}

fn grant_for(
    path: &Path,
    permission: Permission,
    user_sid: &str,
) -> Result<Grant, AppContainerError> {
    let target = walk::Target::preview(path)?;
    let path = target.canonical_directory()?;
    let identity = target.identity;
    let mut hash = Sha256::new();
    hash.update(user_sid.as_bytes());
    hash.update([
        0,
        match permission {
            Permission::Metadata => 0,
            Permission::ToolReadExecute => 1,
        },
    ]);
    hash.update(identity.volume.to_le_bytes());
    hash.update(identity.index.to_le_bytes());
    for unit in path.as_os_str().encode_wide() {
        hash.update(unit.to_le_bytes());
    }
    let capability_name = format!("lpm.filesystem.v1.{}", hex::encode(hash.finalize()));
    let sid = capability_sid(&capability_name)?;
    let configured = has_grant(
        &target.handle,
        &path,
        sid.raw(),
        permission.mask(),
        permission.inheritance(),
    )?;
    Ok(Grant {
        path,
        permission,
        configured,
        links_need_apply: false,
        identity,
        capability_name,
    })
}

/// Resolve an existing directory without following links or junctions in any component.
pub fn canonical_directory(path: &Path) -> Result<PathBuf, AppContainerError> {
    walk::Target::preview(path)?.canonical_directory()
}

/// Preview ancestor metadata and explicitly selected tool permissions without mutations.
pub fn preview(
    project: &Path,
    tools: &[PathBuf],
    user_sid: Option<&str>,
) -> Result<Plan, AppContainerError> {
    preview_paths(&[project.to_path_buf()], tools, user_sid)
}

/// Preview metadata ancestors for multiple roots, plus explicit readable tool trees.
pub fn preview_paths(
    metadata_roots: &[PathBuf],
    tools: &[PathBuf],
    user_sid: Option<&str>,
) -> Result<Plan, AppContainerError> {
    let user_sid = match user_sid {
        Some(value) => normalize_user_sid(value)?,
        None => current_user_sid()?,
    };
    let mut paths = BTreeMap::new();
    let roots = metadata_roots.iter().chain(tools).cloned();
    for root in roots {
        let root = grant_for(&root, Permission::Metadata, &user_sid)?.path;
        for parent in root.ancestors().skip(1) {
            paths
                .entry(parent.to_path_buf())
                .or_insert(Permission::Metadata);
        }
    }
    for tool in tools {
        let tool = grant_for(tool, Permission::ToolReadExecute, &user_sid)?.path;
        if tool.parent().is_none() {
            return Err(failure(
                "a drive root cannot be approved as a tool directory",
            ));
        }
        paths.insert(tool, Permission::ToolReadExecute);
    }
    let mut grants = Vec::new();
    for (path, permission) in paths {
        let mut grant = grant_for(&path, permission, &user_sid)?;
        if permission == Permission::ToolReadExecute && grant.configured {
            let sid = capability_sid(&grant.capability_name)?;
            grant.links_need_apply = holds_link_without(&grant.path, sid.raw())?;
            grant.configured = !grant.links_need_apply;
        }
        // A sandboxed run needs nothing on an ancestor every AppContainer
        // may traverse already, as `C:\Program Files` lets them, and such
        // a directory is often one administrators can't change.
        if permission == Permission::Metadata
            && !grant.configured
            && packages_can_traverse(&grant.path)?
        {
            continue;
        }
        grants.push(grant);
    }
    Ok(Plan { user_sid, grants })
}

/// Whether the tool tree `root` holds a link, anywhere below it and not
/// through another link, that doesn't give `sid` [`LINK_ACCESS`]. It only
/// reads, so a link swapped in meanwhile can't lead it to change anything.
fn holds_link_without(root: &Path, sid: PSID) -> Result<bool, AppContainerError> {
    let unreadable = |path: &Path, source| AppContainerError::InspectDaclPath {
        path: path.to_path_buf(),
        source,
    };
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).map_err(|error| unreadable(&directory, error))? {
            let entry = entry.map_err(|error| unreadable(&directory, error))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|error| unreadable(&path, error))?;
            if kind.is_symlink() {
                if let Some((handle, _)) = open_object_permissions(&path, false, true)?
                    && !has_grant(&handle, &path, sid, LINK_ACCESS, 0)?
                {
                    return Ok(true);
                }
            } else if kind.is_dir() {
                directories.push(path);
            }
        }
    }
    Ok(false)
}

/// Whether every AppContainer may already read `path`'s metadata and
/// traverse it, so a sandboxed run needs no capability or grant there.
fn packages_can_traverse(path: &Path) -> Result<bool, AppContainerError> {
    let mut buffer = vec![0; 64];
    let packages = build_capability_attr(WinBuiltinAnyPackageSid, &mut buffer)?;
    let (handle, _) = open_permissions(path, false)?;
    has_grant(&handle, path, packages.Sid, METADATA_ACCESS, 0)
}

/// Find protected ancestors that need setup, without changing permissions or walking trees.
pub fn required_metadata_setup(roots: &[PathBuf]) -> Result<Vec<PathBuf>, AppContainerError> {
    let user = current_user_sid()?;
    let mut ancestors = std::collections::BTreeSet::new();
    for root in roots {
        let root = root
            .canonicalize()
            .map_err(|error| failure(error.to_string()))?;
        ancestors.extend(root.ancestors().skip(1).map(Path::to_path_buf));
    }
    let mut missing = Vec::new();
    for path in ancestors {
        if grant_for(&path, Permission::Metadata, &user)?.configured
            || packages_can_traverse(&path)?
        {
            continue;
        }
        if open_permissions(&path, true).is_err() {
            missing.push(path);
        }
    }
    Ok(missing)
}

/// A security descriptor as its object stores it.
struct StoredDescriptor(Vec<u32>);

impl StoredDescriptor {
    fn as_raw(&self) -> PSECURITY_DESCRIPTOR {
        self.0.as_ptr().cast_mut().cast()
    }
}

/// The object's DACL as it stores it, inside the descriptor holding it.
///
/// Not as `GetSecurityInfo` gives it: that shows a DACL kept from before
/// automatic inheritance as automatic inheritance would have made it, the
/// entries its parent hands down marked inherited, or the whole list
/// protected when it lacks one of them. Written back, that is what would
/// be stored.
fn read_dacl(
    handle: &HandleGuard,
    path: &Path,
) -> Result<(*mut ACL, StoredDescriptor), AppContainerError> {
    let failed = |win32_error| AppContainerError::ReadDacl {
        path: path.to_path_buf(),
        win32_error,
    };
    let mut descriptor = StoredDescriptor(vec![0; 128]);
    loop {
        let length = (descriptor.0.len() * std::mem::size_of::<u32>()) as u32;
        let mut needed = 0;
        // SAFETY: the live handle has READ_CONTROL and the buffer holds `length` bytes.
        if unsafe {
            GetKernelObjectSecurity(
                handle.as_raw(),
                DACL_SECURITY_INFORMATION,
                descriptor.as_raw(),
                length,
                &mut needed,
            )
        } != 0
        {
            break;
        }
        // SAFETY: reads this thread's last error.
        let error = unsafe { GetLastError() };
        if error != ERROR_INSUFFICIENT_BUFFER || needed <= length {
            return Err(failed(error));
        }
        descriptor
            .0
            .resize((needed as usize).div_ceil(std::mem::size_of::<u32>()), 0);
    }
    let (mut present, mut defaulted) = (0, 0);
    let mut acl = ptr::null_mut();
    // SAFETY: the buffer holds the self-relative descriptor just read, and
    // every output is initialized.
    if unsafe {
        GetSecurityDescriptorDacl(descriptor.as_raw(), &mut present, &mut acl, &mut defaulted)
    } == 0
    {
        // SAFETY: reads this thread's last error.
        return Err(failed(unsafe { GetLastError() }));
    }
    if present == 0 || acl.is_null() {
        return Err(AppContainerError::NullDacl {
            path: path.to_path_buf(),
        });
    }
    Ok((acl, descriptor))
}

fn map_file_mask(mut mask: u32) -> u32 {
    // SAFETY: both pointers are valid for the duration of the call.
    unsafe {
        windows_sys::Win32::Security::MapGenericMask(
            &mut mask,
            &windows_sys::Win32::Security::GENERIC_MAPPING {
                GenericRead: FILE_GENERIC_READ,
                GenericWrite: FILE_GENERIC_WRITE,
                GenericExecute: FILE_GENERIC_EXECUTE,
                GenericAll: windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS,
            },
        );
    }
    mask
}

const PROPAGATION_INHERITANCE_FLAGS: u32 = OBJECT_INHERIT_ACE
    | CONTAINER_INHERIT_ACE
    | windows_sys::Win32::Security::NO_PROPAGATE_INHERIT_ACE;

fn dacl_has_grant(
    acl: *mut ACL,
    sid: PSID,
    mask: u32,
    inheritance: u32,
) -> Result<bool, AppContainerError> {
    let target_mask = map_file_mask(mask);
    let mut granted = 0;
    // SAFETY: the DACL and its ACEs remain owned by the caller's live security descriptor.
    for index in 0..unsafe { (*acl).AceCount } as u32 {
        let mut ace = ptr::null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 {
            return Err(last_error("read a sandbox permission entry"));
        }
        let header = ace as *const windows_sys::Win32::Security::ACE_HEADER;
        unsafe {
            let flags = (*header).AceFlags as u32;
            let inherit_only = flags & windows_sys::Win32::Security::INHERIT_ONLY_ACE != 0;
            // Readiness is conservative when a deny or conditional ACE could
            // override an allow on this object or on children that inherit it.
            if (*header).AceType != ACCESS_ALLOWED_ACE_TYPE {
                if !inherit_only || inheritance != 0 {
                    return Ok(false);
                }
                continue;
            }
            if inherit_only {
                continue;
            }
            let allowed = ace as *const ACCESS_ALLOWED_ACE;
            let inheritance_ok =
                inheritance == 0 || (flags & PROPAGATION_INHERITANCE_FLAGS) == inheritance;
            if EqualSid(ptr::addr_of!((*allowed).SidStart) as PSID, sid) != 0 && inheritance_ok {
                granted |= map_file_mask((*allowed).Mask);
            }
        }
    }
    Ok(granted & target_mask == target_mask)
}

fn has_grant(
    handle: &HandleGuard,
    path: &Path,
    sid: PSID,
    mask: u32,
    inheritance: u32,
) -> Result<bool, AppContainerError> {
    let (acl, _descriptor) = read_dacl(handle, path)?;
    dacl_has_grant(acl, sid, mask, inheritance)
}

/// Returns true when the object already carries exact `mask` rights for `sid`
/// (via explicit or inherited allow entries) with no deny/non-allow ACEs, no
/// broader rights on any explicit or inherited ACE for `sid`, and no leftover
/// explicit inherit-only or mismatched propagation flags.
fn dacl_has_exact_grant(
    acl: *mut ACL,
    sid: PSID,
    mask: u32,
    inheritance: u32,
) -> Result<bool, AppContainerError> {
    let target_mask = map_file_mask(mask);
    let mut granted = 0;
    // SAFETY: the DACL and its ACEs remain owned by the caller's live security descriptor.
    for index in 0..unsafe { (*acl).AceCount } as u32 {
        let mut ace = ptr::null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 {
            return Err(last_error("read a sandbox permission entry"));
        }
        let header = ace as *const windows_sys::Win32::Security::ACE_HEADER;
        unsafe {
            if (*header).AceType != ACCESS_ALLOWED_ACE_TYPE {
                return Ok(false);
            }
            let allowed = ace as *const ACCESS_ALLOWED_ACE;
            if EqualSid(ptr::addr_of!((*allowed).SidStart) as PSID, sid) == 0 {
                continue;
            }
            let flags = (*header).AceFlags as u32;
            let access = map_file_mask((*allowed).Mask);
            if access & !target_mask != 0 {
                return Ok(false);
            }
            let inherited = flags & windows_sys::Win32::Security::INHERITED_ACE != 0;
            let inherit_only = flags & windows_sys::Win32::Security::INHERIT_ONLY_ACE != 0;
            if !inherited && inherit_only {
                return Ok(false);
            }
            if !inherited && (flags & PROPAGATION_INHERITANCE_FLAGS) != inheritance {
                return Ok(false);
            }
            if !inherit_only
                && (inheritance == 0 || (flags & PROPAGATION_INHERITANCE_FLAGS) == inheritance)
            {
                granted |= access;
            }
        }
    }
    Ok(granted == target_mask)
}

fn has_exact_grant(
    handle: &HandleGuard,
    path: &Path,
    sid: PSID,
    mask: u32,
    inheritance: u32,
) -> Result<bool, AppContainerError> {
    let (acl, _descriptor) = read_dacl(handle, path)?;
    dacl_has_exact_grant(acl, sid, mask, inheritance)
}

/// Returns true when `acl` contains an inherited allow ACE for `sid` carrying
/// access bits outside `mask`, which `SetEntriesInAclW(SET_ACCESS)` alone
/// would leave in place.
fn dacl_has_broader_inherited_allow(
    acl: *mut ACL,
    sid: PSID,
    mask: u32,
) -> Result<bool, AppContainerError> {
    let target_mask = map_file_mask(mask);
    // SAFETY: the DACL and its ACEs remain owned by the caller's live security descriptor.
    for index in 0..unsafe { (*acl).AceCount } as u32 {
        let mut ace = ptr::null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 {
            return Err(last_error("read a sandbox permission entry"));
        }
        let header = ace as *const windows_sys::Win32::Security::ACE_HEADER;
        unsafe {
            let flags = (*header).AceFlags as u32;
            if (*header).AceType != ACCESS_ALLOWED_ACE_TYPE
                || flags & windows_sys::Win32::Security::INHERITED_ACE == 0
            {
                continue;
            }
            let allowed = ace as *const ACCESS_ALLOWED_ACE;
            if EqualSid(ptr::addr_of!((*allowed).SidStart) as PSID, sid) != 0
                && map_file_mask((*allowed).Mask) & !target_mask != 0
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// How an object's DACL takes part in inheritance: whether it is protected
/// from its parent's entries, and whether its inherited entries are ones
/// the system keeps in step with the parent's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DaclInheritance(SECURITY_DESCRIPTOR_CONTROL);

impl DaclInheritance {
    const BITS: SECURITY_DESCRIPTOR_CONTROL = SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED;

    /// What the descriptor [`read_dacl`] returned says of its object.
    fn of(descriptor: &StoredDescriptor) -> Result<Self, AppContainerError> {
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: the descriptor is live and both outputs are correctly typed.
        if unsafe { GetSecurityDescriptorControl(descriptor.as_raw(), &mut control, &mut revision) }
            == 0
        {
            return Err(last_error("read how a sandbox permission target inherits"));
        }
        Ok(Self(control & Self::BITS))
    }

    /// The bits a write carries to leave the object as it is. The system
    /// keeps "auto-inherited" only when the request bit comes with it.
    fn requested(self) -> SECURITY_DESCRIPTOR_CONTROL {
        if self.0 & SE_DACL_AUTO_INHERITED == 0 {
            self.0
        } else {
            self.0 | SE_DACL_AUTO_INHERIT_REQ
        }
    }
}

/// Which of an object's entries a DACL write changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rewrite {
    /// Its own.
    Own,
    /// The ones it inherited from its parent as well.
    Inherited,
}

impl Rewrite {
    fn of(filtered: &super::FilteredDacl) -> Self {
        if filtered.inherited {
            Self::Inherited
        } else {
            Self::Own
        }
    }
}

/// Replaces the object's DACL and nothing else, leaving it to inherit as
/// `inheritance` says.
///
/// A write that keeps an object's inherited entries in step with its
/// parent's sets the object's own entries and keeps the inherited ones the
/// object already has, whatever the list it is given holds. One that
/// changes those too therefore first replaces the whole list, which stops
/// the system keeping them in step, and then asks for that again.
fn write_dacl(
    handle: &HandleGuard,
    path: &Path,
    acl: *mut ACL,
    inheritance: DaclInheritance,
    rewrite: Rewrite,
) -> Result<(), AppContainerError> {
    if rewrite == Rewrite::Inherited && inheritance.0 & SE_DACL_AUTO_INHERITED != 0 {
        set_dacl(handle, path, acl, inheritance.0 & SE_DACL_PROTECTED)?;
    }
    set_dacl(handle, path, acl, inheritance.requested())
}

/// One DACL write, with `control` as the bits that say how the object
/// inherits. Windows takes "auto-inherited" from the write: one that
/// named none would stop it treating the object's inherited entries as
/// inherited.
fn set_dacl(
    handle: &HandleGuard,
    path: &Path,
    acl: *mut ACL,
    control: SECURITY_DESCRIPTOR_CONTROL,
) -> Result<(), AppContainerError> {
    let mut descriptor = windows_sys::Win32::Security::SECURITY_DESCRIPTOR::default();
    // SAFETY: the initialized descriptor borrows the live ACL for the duration of the call.
    let success = unsafe {
        let raw = ptr::addr_of_mut!(descriptor).cast();
        windows_sys::Win32::Security::InitializeSecurityDescriptor(raw, 1) != 0
            && windows_sys::Win32::Security::SetSecurityDescriptorDacl(raw, 1, acl, 0) != 0
            && windows_sys::Win32::Security::SetSecurityDescriptorControl(
                raw,
                DaclInheritance::BITS | SE_DACL_AUTO_INHERIT_REQ,
                control,
            ) != 0
            && windows_sys::Win32::Security::SetKernelObjectSecurity(
                handle.as_raw(),
                DACL_SECURITY_INFORMATION,
                raw,
            ) != 0
    };
    if !success {
        return Err(AppContainerError::WriteDacl {
            path: path.to_path_buf(),
            win32_error: unsafe { GetLastError() },
        });
    }
    Ok(())
}

fn lock_object(identity: Identity) -> Result<ProfileCreationLock, AppContainerError> {
    let name = format!(
        r"Global\LpmSandboxDacl-{:08x}-{:016x}",
        identity.volume, identity.index
    );
    lock_named(&name)
}

pub(super) fn lock_named(name: &str) -> Result<ProfileCreationLock, AppContainerError> {
    match lock_named_within(name, INFINITE)? {
        Some(lock) => Ok(lock),
        None => Err(failure("the sandbox permission lock was never free")),
    }
}

/// Takes the lock `name`, or gives `None` when another holder keeps it
/// for longer than `wait_ms`.
pub(super) fn lock_named_within(
    name: &str,
    wait_ms: u32,
) -> Result<Option<ProfileCreationLock>, AppContainerError> {
    match lock_named_while_running(name, wait_ms, None)? {
        LockWait::Held(lock) => Ok(Some(lock)),
        LockWait::TimedOut | LockWait::WatchedEnded => Ok(None),
    }
}

pub(super) enum LockWait {
    Held(ProfileCreationLock),
    TimedOut,
    /// The process that was watched ended before the lock was free.
    WatchedEnded,
}

struct CachedMutexDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: The self-relative SECURITY_DESCRIPTOR allocated by
// ConvertStringSecurityDescriptorToSecurityDescriptorW is immutable once
// constructed and lives for the process lifetime.
unsafe impl Send for CachedMutexDescriptor {}
unsafe impl Sync for CachedMutexDescriptor {}

fn cached_permission_lock_descriptor() -> Result<PSECURITY_DESCRIPTOR, AppContainerError> {
    static DESCRIPTOR: std::sync::OnceLock<CachedMutexDescriptor> = std::sync::OnceLock::new();
    if let Some(cached) = DESCRIPTOR.get() {
        return Ok(cached.0);
    }
    let sddl = str_to_wide_with_nul("D:(A;;0x00100001;;;AU)(A;;GA;;;SY)");
    let mut descriptor = ptr::null_mut();
    // SAFETY: the SDDL is terminated and the descriptor is LocalFree-owned on success.
    if unsafe {
        windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(last_error("create the permission lock descriptor"));
    }
    match DESCRIPTOR.set(CachedMutexDescriptor(descriptor)) {
        Ok(()) => Ok(descriptor),
        Err(_) => {
            // Another thread initialized the OnceLock concurrently; free our duplicate.
            let _dup = LocalAllocGuard(descriptor.cast());
            Ok(DESCRIPTOR.get().expect("OnceLock was initialized").0)
        }
    }
}

/// Takes the lock `name` as [`lock_named_within`] does, and stops waiting
/// for it once the process `watched` has ended as well.
pub(super) fn lock_named_while_running(
    name: &str,
    wait_ms: u32,
    watched: Option<HANDLE>,
) -> Result<LockWait, AppContainerError> {
    let wide = str_to_wide_with_nul(name);
    let descriptor = cached_permission_lock_descriptor()?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // Different logon sessions can update the same DACL. Share only mutex
    // synchronization/modification rights, never filesystem permissions.
    // SAFETY: the name and descriptor live through the non-inheriting create call.
    let raw = unsafe {
        windows_sys::Win32::System::Threading::CreateMutexExW(
            &attributes,
            wide.as_ptr(),
            0,
            0x0010_0001,
        )
    };
    if raw.is_null() {
        return Err(last_error("open the sandbox permission lock"));
    }
    let handle = HandleGuard(raw);
    let wait = match watched {
        Some(process) => {
            let handles = [raw, process];
            // SAFETY: both handles are open and the array outlives the call.
            unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, wait_ms) }
        }
        // SAFETY: the mutex handle is open for the wait.
        None => unsafe { WaitForSingleObject(raw, wait_ms) },
    };
    match wait {
        WAIT_OBJECT_0 | WAIT_ABANDONED => {
            let lock = ProfileCreationLock(handle);
            // SAFETY: the watched handle is open, and a zero timeout only
            // reads its state.
            let ended_too = watched
                .is_some_and(|process| unsafe { WaitForSingleObject(process, 0) } == WAIT_OBJECT_0);
            Ok(if ended_too {
                LockWait::WatchedEnded
            } else {
                LockWait::Held(lock)
            })
        }
        windows_sys::Win32::Foundation::WAIT_TIMEOUT => Ok(LockWait::TimedOut),
        ended if watched.is_some() && ended == WAIT_OBJECT_0 + 1 => Ok(LockWait::WatchedEnded),
        _ => Err(last_error("acquire the sandbox permission lock")),
    }
}

pub(super) fn update_ace(
    path: &Path,
    sid: PSID,
    grant: Option<(u32, u32)>,
) -> Result<(), AppContainerError> {
    let (handle, identity) = open_permissions(path, true)?;
    let _lock = lock_object(identity)?;
    update_open_ace(&handle, path, sid, grant)
}

/// Removes the access-allowed ACEs whose SID `drops` picks from `path`'s
/// DACL, under the lock every DACL update here takes, and says how many
/// it removed. A DACL it would leave as it is isn't written, nor is one
/// this user can't change a failure when it holds none of them: a
/// best-effort grant on a SYSTEM-owned PATH directory never landed there.
pub(super) fn remove_allowed_aces_where(
    path: &Path,
    drops: impl Fn(PSID) -> bool,
) -> Result<usize, AppContainerError> {
    remove_aces_where(path, super::ACCESS_ALLOWED_ACE_TYPE, drops)
}

/// [`remove_allowed_aces_where`] on `path` itself, a link, which a granted
/// tree gives [`LINK_ACCESS`]. An entry that is no longer a link holds
/// none of that access.
pub(super) fn remove_allowed_link_aces_where(
    path: &Path,
    drops: impl Fn(PSID) -> bool,
) -> Result<usize, AppContainerError> {
    remove_object_aces_where(path, true, super::ACCESS_ALLOWED_ACE_TYPE, drops)
}

/// [`remove_allowed_aces_where`] for the ACEs of `ace_type`, an allow or
/// a deny type.
fn remove_aces_where(
    path: &Path,
    ace_type: u8,
    drops: impl Fn(PSID) -> bool,
) -> Result<usize, AppContainerError> {
    remove_object_aces_where(path, false, ace_type, drops)
}

/// [`remove_aces_where`] on `path` when it is a link exactly when `link`
/// says.
fn remove_object_aces_where(
    path: &Path,
    link: bool,
    ace_type: u8,
    drops: impl Fn(PSID) -> bool,
) -> Result<usize, AppContainerError> {
    let not_the_entry = || {
        if link {
            Ok(0)
        } else {
            Err(AppContainerError::ReparsePointRoot {
                path: path.to_path_buf(),
            })
        }
    };
    let (handle, identity) = match open_object_permissions(path, true, link) {
        Ok(Some(opened)) => opened,
        Ok(None) => return not_the_entry(),
        Err(
            error @ AppContainerError::WriteDacl {
                win32_error: ERROR_ACCESS_DENIED,
                ..
            },
        ) => {
            let Some((handle, _)) = open_object_permissions(path, false, link)? else {
                return not_the_entry();
            };
            let (old, _descriptor) = read_dacl(&handle, path)?;
            let held = super::dacl_without_aces_where(path, old, ace_type, &drops)?.removed;
            return if held == 0 { Ok(0) } else { Err(error) };
        }
        Err(error) => return Err(error),
    };
    let _lock = lock_object(identity)?;
    let (old, descriptor) = read_dacl(&handle, path)?;
    let mut filtered = super::dacl_without_aces_where(path, old, ace_type, drops)?;
    if filtered.removed > 0 {
        write_dacl(
            &handle,
            path,
            filtered.acl.as_mut_ptr().cast(),
            DaclInheritance::of(&descriptor)?,
            Rewrite::of(&filtered),
        )?;
    }
    Ok(filtered.removed)
}

fn update_open_ace(
    handle: &HandleGuard,
    path: &Path,
    sid: PSID,
    grant: Option<(u32, u32)>,
) -> Result<(), AppContainerError> {
    match grant {
        Some((mask, inheritance)) => {
            let (old, descriptor) = read_dacl(handle, path)?;
            if dacl_has_exact_grant(old, sid, mask, inheritance)? {
                return Ok(());
            }
            let mut stripped_inherited = if dacl_has_broader_inherited_allow(old, sid, mask)? {
                // SAFETY: both SIDs are valid for the comparison.
                Some(super::dacl_without_allowed_aces_where(
                    path,
                    old,
                    |ace| unsafe { EqualSid(ace, sid) != 0 },
                )?)
            } else {
                None
            };
            let (base_acl, rewrite) = match stripped_inherited.as_mut() {
                Some(filtered) => (filtered.acl.as_mut_ptr().cast(), Rewrite::of(filtered)),
                None => (old, Rewrite::Own),
            };
            let entry = EXPLICIT_ACCESS_W {
                grfAccessPermissions: mask,
                grfAccessMode: SET_ACCESS,
                grfInheritance: inheritance,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: ptr::null_mut(),
                    MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_GROUP,
                    ptstrName: sid.cast(),
                },
            };
            let mut updated = ptr::null_mut();
            // SAFETY: the SID and base ACL remain live through the synchronous merge.
            let error = unsafe { SetEntriesInAclW(1, &entry, base_acl, &mut updated) };
            if error != ERROR_SUCCESS {
                return Err(AppContainerError::MergeDacl {
                    path: path.to_path_buf(),
                    win32_error: error,
                });
            }
            let _updated = LocalAllocGuard(updated.cast());
            // Do not roll back to `old` if the second write of `Rewrite::Inherited`
            // fails: the first write already narrowed access, and restoring `old`
            // would reinstate revoked permissions.
            write_dacl(
                handle,
                path,
                updated,
                DaclInheritance::of(&descriptor)?,
                rewrite,
            )
        }
        None => remove_open_ace(handle, path, sid).map(|_| ()),
    }
}

/// A DACL as an object held it before a removal, and what writes it back.
struct ReplacedDacl {
    dacl: Vec<u32>,
    inheritance: DaclInheritance,
    rewrite: Rewrite,
}

impl ReplacedDacl {
    fn restore(&mut self, handle: &HandleGuard, path: &Path) -> Result<(), AppContainerError> {
        write_dacl(
            handle,
            path,
            self.dacl.as_mut_ptr().cast(),
            self.inheritance,
            self.rewrite,
        )
    }
}

/// Takes `sid`'s allow entries out of the open object's DACL, writing
/// nothing when it holds none, and gives back the DACL it had when it did.
fn remove_open_ace(
    handle: &HandleGuard,
    path: &Path,
    sid: PSID,
) -> Result<Option<ReplacedDacl>, AppContainerError> {
    let (old, descriptor) = read_dacl(handle, path)?;
    // SAFETY: both SIDs are valid for the comparison.
    let mut filtered = super::dacl_without_allowed_aces_where(path, old, |ace| unsafe {
        EqualSid(ace, sid) != 0
    })?;
    if filtered.removed == 0 {
        return Ok(None);
    }
    // SAFETY: `old` is the DACL inside the live descriptor, `AclSize` bytes long.
    let size = usize::from(unsafe { (*old).AclSize });
    let mut saved = vec![0u32; size.div_ceil(std::mem::size_of::<u32>())];
    // SAFETY: `saved` holds at least `size` bytes and doesn't overlap `old`.
    unsafe { ptr::copy_nonoverlapping(old.cast::<u8>(), saved.as_mut_ptr().cast::<u8>(), size) };
    let inheritance = DaclInheritance::of(&descriptor)?;
    let rewrite = Rewrite::of(&filtered);
    let mut replaced = ReplacedDacl {
        dacl: saved,
        inheritance,
        rewrite,
    };
    if let Err(error) = write_dacl(
        handle,
        path,
        filtered.acl.as_mut_ptr().cast(),
        inheritance,
        rewrite,
    ) {
        // The first of the two writes a removal of inherited entries makes
        // may have gone through, and the caller is told of no removal to
        // undo.
        if rewrite == Rewrite::Inherited {
            let _ = replaced.restore(handle, path);
        }
        return Err(error);
    }
    Ok(Some(replaced))
}

/// A tree that receives a lifecycle grant: its root, opened once by path,
/// and every entry below it, opened relative to that handle by
/// [`walk::Target::below`]. Lifecycle scripts running at the same time can
/// write inside the tree, so a name listed as a directory may be a junction
/// by the time its entries are granted; a grant reached through it would
/// land outside the tree and never be revoked.
pub(super) struct GrantTree {
    root: walk::Target,
    path: PathBuf,
}

// SAFETY: threads only open entries relative to the root handle, which the
// kernel serves concurrently; the handle is closed once, when the tree drops.
unsafe impl Sync for GrantTree {}

impl GrantTree {
    /// Opens `path` for a grant. Links among its ancestors are followed, as
    /// a configured root may sit below one, but a root that is itself a link
    /// is refused.
    pub(super) fn open(path: &Path) -> Result<Self, AppContainerError> {
        let (handle, identity) = open_permissions(path, true)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is live and the output is correctly sized.
        if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
            return Err(last_error("inspect a sandbox grant root"));
        }
        Ok(Self {
            root: walk::Target {
                handle,
                identity,
                directory: info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
                link: false,
            },
            path: path.to_path_buf(),
        })
    }

    /// Opens `path` for a grant from `base`, a writable root above it,
    /// refusing a reparse point anywhere between the two: a script may turn
    /// any directory below `base` into one.
    pub(super) fn open_below(base: &Path, path: &Path) -> Result<Self, AppContainerError> {
        let relative = path.strip_prefix(base).map_err(|_| {
            failure(format!(
                "{} is outside the writable root {}",
                path.display(),
                base.display()
            ))
        })?;
        let (handle, identity) = open_permissions(base, false)?;
        let base = walk::Target {
            handle,
            identity,
            directory: true,
            link: false,
        };
        Ok(Self {
            root: base.below(relative, path)?,
            path: path.to_path_buf(),
        })
    }

    pub(super) fn is_directory(&self) -> bool {
        self.root.directory
    }

    pub(super) fn grant_root(&self, sid: PSID, grant: (u32, u32)) -> Result<(), AppContainerError> {
        update_pinned_ace_with_identity(
            &self.root.handle,
            self.root.identity,
            self.root.directory,
            &self.path,
            sid,
            Some(grant),
        )
    }

    /// Grants `sid` on `path`, an entry below the root, opened without
    /// passing through a reparse point anywhere below the root.
    pub(super) fn grant_entry(
        &self,
        path: &Path,
        sid: PSID,
        grant: (u32, u32),
    ) -> Result<(), AppContainerError> {
        let entry = self.root.below(self.relative(path)?, path)?;
        update_pinned_ace_with_identity(
            &entry.handle,
            entry.identity,
            entry.directory,
            path,
            sid,
            Some(grant),
        )
    }

    /// Gives `sid` [`LINK_ACCESS`] on `path`, a link below the root, opened
    /// as the link itself without passing through a reparse point on the
    /// way. Nothing is set on what the link leads to.
    pub(super) fn grant_link(&self, path: &Path, sid: PSID) -> Result<(), AppContainerError> {
        let link = self.root.link_below(self.relative(path)?, path)?;
        update_pinned_ace_with_identity(
            &link.handle,
            link.identity,
            false,
            path,
            sid,
            Some((LINK_ACCESS, 0)),
        )
    }

    fn relative<'a>(&self, path: &'a Path) -> Result<&'a Path, AppContainerError> {
        path.strip_prefix(&self.path).map_err(|_| {
            failure(format!(
                "{} is outside the sandbox grant root {}",
                path.display(),
                self.path.display()
            ))
        })
    }
}

/// Denies `sid` reading `path` and removes any allow entry it has there,
/// leaving every other entry and the file's inheritance as they were. The
/// update holds the lock every DACL write here takes: runs of other packages
/// deny and release their own SIDs on the same project secrets at the same
/// time, and none may undo another's denial or lose a grant update.
pub(super) fn deny_appcontainer_read(path: &Path, sid: PSID) -> Result<(), AppContainerError> {
    let (handle, identity) = open_permissions(path, true)?;
    let _lock = lock_object(identity)?;
    let (old, descriptor) = read_dacl(&handle, path)?;
    let mut filtered = dacl_without_allowed_aces_for_sid(path, old, sid)?;
    let rewrite = Rewrite::of(&filtered);
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        grfAccessMode: windows_sys::Win32::Security::Authorization::DENY_ACCESS,
        grfInheritance: 0,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_GROUP,
            ptstrName: sid.cast(),
        },
    };
    let mut denied = ptr::null_mut();
    // SAFETY: the filtered ACL and the SID remain valid through the merge,
    // which places the explicit deny ahead of every allow.
    let error =
        unsafe { SetEntriesInAclW(1, &entry, filtered.acl.as_mut_ptr().cast(), &mut denied) };
    if error != ERROR_SUCCESS {
        return Err(AppContainerError::MergeDacl {
            path: path.to_path_buf(),
            win32_error: error,
        });
    }
    let _denied = LocalAllocGuard(denied.cast());
    write_dacl(
        &handle,
        path,
        denied,
        DaclInheritance::of(&descriptor)?,
        rewrite,
    )
}

/// Removes the read denial [`deny_appcontainer_read`] gave `sid` on `path`,
/// and nothing else, under the same lock. A path this user can't change
/// that holds no such denial needs nothing: none could be set there.
pub(super) fn remove_appcontainer_read_deny(
    path: &Path,
    sid: PSID,
) -> Result<(), AppContainerError> {
    remove_aces_where(path, ACCESS_DENIED_ACE_TYPE, |ace_sid| {
        // SAFETY: both SIDs are valid for the comparison.
        unsafe { EqualSid(ace_sid, sid) != 0 }
    })
    .map(|_| ())
}

// Reject reparses during the kernel path lookup. Child traversal then uses
// directory handles, because a pinned directory can still become a junction.
fn pin_grant(entry: &Grant) -> Result<(Vec<walk::Target>, walk::Target), AppContainerError> {
    let mut parents = Vec::new();
    for ancestor in entry
        .path
        .ancestors()
        .skip(1)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        parents.push(walk::Target::open(ancestor, false)?);
    }
    let root = walk::Target::open(&entry.path, true)?;
    if root.identity != entry.identity {
        return Err(failure(format!(
            "{} changed after the preview; create a new preview",
            entry.path.display()
        )));
    }
    Ok((parents, root))
}

fn update_pinned_ace(
    handle: &HandleGuard,
    path: &Path,
    sid: PSID,
    value: Option<(u32, u32)>,
) -> Result<(), AppContainerError> {
    if let Some((mask, inheritance)) = value
        && has_exact_grant(handle, path, sid, mask, inheritance)?
    {
        return Ok(());
    }
    let _lock = lock_pinned(handle)?;
    update_open_ace(handle, path, sid, value)
}

fn update_pinned_ace_with_identity(
    handle: &HandleGuard,
    identity: Identity,
    is_directory: bool,
    path: &Path,
    sid: PSID,
    value: Option<(u32, u32)>,
) -> Result<(), AppContainerError> {
    if let Some((mask, inheritance)) = value {
        if !is_directory {
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: `handle` is live and `info` is valid writable storage.
            if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
                return Err(last_error("inspect file link count before sandbox grant"));
            }
            if info.nNumberOfLinks > 1 {
                return Err(failure(format!(
                    "{} has multiple hard links (nlink={}); refusing to mutate DACL on shared inode",
                    path.display(),
                    info.nNumberOfLinks
                )));
            }
        }
        let effective_inheritance = if is_directory { inheritance } else { 0 };
        if has_exact_grant(handle, path, sid, mask, effective_inheritance)? {
            return Ok(());
        }
        let _lock = lock_object(identity)?;
        return update_open_ace(handle, path, sid, Some((mask, effective_inheritance)));
    }
    let _lock = lock_object(identity)?;
    update_open_ace(handle, path, sid, None)
}

/// The lock on the object `handle` has open, which every DACL change to it
/// takes.
fn lock_pinned(handle: &HandleGuard) -> Result<impl Drop, AppContainerError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the pinned file handle is live and the output is correctly sized.
    if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
        return Err(last_error("inspect the pinned permission target"));
    }
    lock_object(Identity {
        volume: info.dwVolumeSerialNumber,
        index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    })
}

/// A DACL a removal replaced, kept with the object it belongs to, so that
/// undoing the run writes back exactly that.
pub(super) struct SavedDacl {
    handle: HandleGuard,
    path: PathBuf,
    replaced: ReplacedDacl,
}

/// Takes `sid`'s entries out of the pinned object's DACL, as
/// [`update_pinned_ace`] does, and adds the DACL it had to `journal` when
/// it held any.
pub(super) fn remove_pinned_ace_saving(
    handle: &HandleGuard,
    path: &Path,
    sid: PSID,
    journal: &mut Vec<SavedDacl>,
) -> Result<(), AppContainerError> {
    let _lock = lock_pinned(handle)?;
    let Some(mut replaced) = remove_open_ace(handle, path, sid)? else {
        return Ok(());
    };
    let mut duplicate = ptr::null_mut();
    // SAFETY: both process handles are this process's pseudo handle, and
    // `handle` is live; the duplicate is owned by the guard below.
    if unsafe {
        windows_sys::Win32::Foundation::DuplicateHandle(
            GetCurrentProcess(),
            handle.as_raw(),
            GetCurrentProcess(),
            &mut duplicate,
            0,
            0,
            windows_sys::Win32::Foundation::DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        let error = last_error("keep the permission target open to undo a removal");
        // Put this one back now: nothing else would.
        let _ = replaced.restore(handle, path);
        return Err(error);
    }
    journal.push(SavedDacl {
        handle: HandleGuard(duplicate),
        path: path.to_path_buf(),
        replaced,
    });
    Ok(())
}

/// Writes back, newest first, the DACLs a removal replaced.
fn restore_saved(journal: Vec<SavedDacl>) -> Result<(), AppContainerError> {
    let mut first_error = None;
    for mut saved in journal.into_iter().rev() {
        let restored = lock_pinned(&saved.handle)
            .and_then(|_lock| saved.replaced.restore(&saved.handle, &saved.path));
        if let Err(error) = restored {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Apply or remove only the previewed capabilities. This function never runs package scripts.
/// It opens every directory before it changes one, and a failure partway
/// puts back what it had changed.
pub fn apply(plan: &Plan, remove: bool) -> Result<(), AppContainerError> {
    if !is_elevated()? {
        return Err(failure(
            "open an administrator terminal to apply or remove permissions; keep publishing in your normal terminal",
        ));
    }
    apply_plan(plan, remove)
}

fn apply_plan(plan: &Plan, remove: bool) -> Result<(), AppContainerError> {
    // Every tree's setup lock is held, taken in one order, from the first
    // look until the last change or undo: another run's change to these
    // trees can't land between what this run found and what it puts back.
    let mut capabilities: Vec<&str> = plan
        .grants
        .iter()
        .map(|entry| entry.capability_name.as_str())
        .collect();
    capabilities.sort_unstable();
    capabilities.dedup();
    let _setup_locks = capabilities
        .into_iter()
        .map(|name| lock_named(&format!(r"Global\LpmSandboxSetup-{name}")))
        .collect::<Result<Vec<_>, _>>()?;
    // Each directory is opened, and whether it holds its capability noted,
    // before any changes: what a failure puts back is what this run found.
    let targets = plan
        .grants
        .iter()
        .map(|entry| {
            let (parents, root) = pin_grant(entry)?;
            let sid = capability_sid(&entry.capability_name)?;
            let held = holds_ace(&root.handle, &entry.path, sid.raw())?;
            Ok((parents, root, sid, held))
        })
        .collect::<Result<Vec<_>, AppContainerError>>()
        .map_err(|error| failure(format!("{}. Nothing was changed", setup_reason(error))))?;
    // What each removal replaced, in order, to write back on a failure: a
    // removal that granted the tree again would also reach files that never
    // held the capability.
    let mut removed: Vec<Vec<SavedDacl>> = Vec::with_capacity(plan.grants.len());
    for (index, entry) in plan.grants.iter().enumerate() {
        let (_, root, sid, _) = &targets[index];
        let changed = if remove {
            let mut journal = Vec::new();
            let changed = change_grant_saving(entry, root, sid, false, Some(&mut journal));
            removed.push(journal);
            changed
        } else {
            change_grant(entry, root, sid, true)
        };
        let Err(error) = changed else {
            continue;
        };
        let mut undo_error = None;
        for journal in removed.drain(..).rev() {
            if let Err(error) = restore_saved(journal) {
                undo_error.get_or_insert(error);
            }
        }
        for (undone, entry) in plan.grants[..=index].iter().enumerate().rev() {
            let (_, root, sid, held) = &targets[undone];
            let undo = match (remove, *held) {
                // A removal is undone from what it saved, above.
                (true, _) => Ok(()),
                // A grant that wasn't there before: remove it again.
                (false, false) => change_grant(entry, root, sid, false),
                // Applying again took away only the root's entry, while it
                // walked the tree, and gave it back unless it stopped there.
                (false, true) if undone == index => restore_root(entry, root, sid),
                _ => Ok(()),
            };
            if let Err(error) = undo {
                undo_error.get_or_insert(error);
            }
        }
        let stopped = format!(
            "permission setup stopped at {}: {}",
            entry.path.display(),
            setup_reason(error)
        );
        // Applying a tool tree again grants what it reaches below the root
        // as it walks, and puts back only the root's own entry.
        let reapplied_tool =
            !remove && targets[index].3 && entry.permission == Permission::ToolReadExecute;
        return Err(failure(match undo_error {
            None if reapplied_tool => format!(
                "{stopped}. It put back what it had changed, except that files in that tool tree it reached may now be readable, as the rest of the tree already is"
            ),
            None => format!("{stopped}. It put back what it had changed"),
            Some(undo_error) => format!(
                "{stopped}. Putting back what it had changed failed too ({}), so some permissions may have changed; preview and retry the same operation",
                setup_reason(undo_error)
            ),
        }));
    }
    Ok(())
}

/// `error`'s message without the "setup failed" its [`failure`] wrapper
/// adds again.
fn setup_reason(error: AppContainerError) -> String {
    match error {
        AppContainerError::Setup { reason } => reason,
        other => other.to_string(),
    }
}

/// Whether `path`'s DACL holds an access-allowed entry for `sid`.
fn holds_ace(handle: &HandleGuard, path: &Path, sid: PSID) -> Result<bool, AppContainerError> {
    let (dacl, _descriptor) = read_dacl(handle, path)?;
    // SAFETY: both SIDs are valid for the comparison.
    let held = super::dacl_without_allowed_aces_where(path, dacl, |ace| unsafe {
        EqualSid(ace, sid) != 0
    })?
    .removed;
    Ok(held > 0)
}

/// Gives `entry`'s root its capability entry back, as it had before.
fn restore_root(
    entry: &Grant,
    root: &walk::Target,
    sid: &CapabilitySid,
) -> Result<(), AppContainerError> {
    let _setup_lock = lock_named(&format!(
        r"Global\LpmSandboxSetup-{}",
        entry.capability_name
    ))?;
    update_pinned_ace(
        &root.handle,
        &entry.path,
        sid.raw(),
        Some((entry.permission.mask(), entry.permission.inheritance())),
    )
}

/// Grants `entry`'s capability on its pinned `root`, or removes it.
fn change_grant(
    entry: &Grant,
    root: &walk::Target,
    sid: &CapabilitySid,
    grant: bool,
) -> Result<(), AppContainerError> {
    change_grant_saving(entry, root, sid, grant, None)
}

/// [`change_grant`], adding to `journal`, for a removal, each DACL it
/// replaces, so that undoing it puts back only what was there.
fn change_grant_saving(
    entry: &Grant,
    root: &walk::Target,
    sid: &CapabilitySid,
    grant: bool,
    mut journal: Option<&mut Vec<SavedDacl>>,
) -> Result<(), AppContainerError> {
    // Serialize the complete tree update separately from individual DACL
    // merges, including across administrator accounts and logon sessions.
    let _setup_lock = lock_named(&format!(
        r"Global\LpmSandboxSetup-{}",
        entry.capability_name
    ))?;
    let value = grant.then_some((entry.permission.mask(), entry.permission.inheritance()));
    let remove_root = |journal: Option<&mut Vec<SavedDacl>>| match journal {
        Some(journal) => remove_pinned_ace_saving(&root.handle, &entry.path, sid.raw(), journal),
        None => update_pinned_ace(&root.handle, &entry.path, sid.raw(), None),
    };
    if entry.permission == Permission::ToolReadExecute {
        // Re-applying also deactivates the root until the walk completes.
        remove_root(journal.as_deref_mut())?;
        walk::children_saving(root, &entry.path, sid.raw(), value, journal.as_deref_mut())?;
    }
    match value {
        Some(_) => update_pinned_ace(&root.handle, &entry.path, sid.raw(), value),
        None => remove_root(journal),
    }
}

pub(super) struct PreparedAccess<'a> {
    pub(super) capabilities: Vec<CapabilitySid>,
    pub(super) configured_tools: HashSet<PathBuf>,
    temporary: Vec<PathBuf>,
    /// The links the run's identity may resolve until the run ends.
    links: Vec<PathBuf>,
    invocation: &'a SidGuard,
}

impl<'a> PreparedAccess<'a> {
    fn new(invocation: &'a SidGuard) -> Self {
        Self {
            capabilities: Vec::new(),
            configured_tools: HashSet::new(),
            temporary: Vec::new(),
            links: Vec::new(),
            invocation,
        }
    }

    /// Lets the run's identity resolve each of `links` until the run ends
    /// (see [`resolve_link`]). One that is gone, or is no longer a link,
    /// gets nothing, as it holds nothing to take back.
    /// Each parent is opened once for the links in it, which sit together
    /// in a sorted list.
    fn resolve_links(&mut self, links: &[PathBuf]) -> Result<(), AppContainerError> {
        for in_one_folder in links.chunk_by(|left, right| left.parent() == right.parent()) {
            let Some(parent) = in_one_folder[0].parent() else {
                continue;
            };
            let parent = match open_link_parent(parent) {
                Ok(parent) => parent,
                Err(error) if identity::left_the_tree(&error) => continue,
                Err(error) => return Err(error),
            };
            for link in in_one_folder {
                match resolve_link_in(&parent, link, self.invocation.0) {
                    Ok(()) => self.links.push(link.clone()),
                    Err(error) if identity::left_the_tree(&error) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }

    /// Takes back what this run set outside its trees, and says what it
    /// took back: the directories it passed through, then the links it
    /// resolved. A link that is gone, or is no longer a link, holds nothing
    /// of the run. What it couldn't take back is logged.
    pub(super) fn release(&mut self) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let sid = self.invocation.0;
        let mut released_links = Vec::with_capacity(self.links.len());
        for link in std::mem::take(&mut self.links).into_iter().rev() {
            // SAFETY: both SIDs are valid for the comparison.
            match remove_allowed_link_aces_where(&link, |ace| unsafe { EqualSid(ace, sid) != 0 }) {
                Ok(_) => released_links.push(link),
                Err(error) if identity::left_the_tree(&error) => released_links.push(link),
                Err(error) => {
                    tracing::warn!(
                        target: "lpm_sandbox::helper_appcontainer",
                        "couldn't take back this run's access to the link {}: {error}",
                        link.display(),
                    );
                }
            }
        }
        let mut released = Vec::with_capacity(self.temporary.len());
        for path in std::mem::take(&mut self.temporary).into_iter().rev() {
            match update_ace(&path, self.invocation.0, None) {
                Ok(()) => released.push(path),
                Err(error) => {
                    tracing::warn!(
                        target: "lpm_sandbox::helper_appcontainer",
                        "couldn't take back this run's access to {}: {error}",
                        path.display(),
                    );
                }
            }
        }
        (released, released_links)
    }
}

/// Opens `parent`, the directory a listed link is in, to open its links
/// from.
fn open_link_parent(parent: &Path) -> Result<walk::Target, AppContainerError> {
    let (handle, identity) = open_permissions(parent, false)?;
    Ok(walk::Target {
        handle,
        identity,
        directory: true,
        link: false,
    })
}

/// Gives `sid` [`LINK_ACCESS`] on `link`, an entry of `parent`, itself, and
/// nothing on what it leads to. The link is opened from `parent` by a
/// lookup that passes through no reparse point, and refused
/// ([`AppContainerError::NotALink`]) unless it is a link.
fn resolve_link_in(parent: &walk::Target, link: &Path, sid: PSID) -> Result<(), AppContainerError> {
    let Some(name) = link.file_name() else {
        return Err(AppContainerError::NotALink {
            path: link.to_path_buf(),
        });
    };
    let opened = parent.link_below(Path::new(name), link)?;
    update_pinned_ace_with_identity(
        &opened.handle,
        opened.identity,
        false,
        link,
        sid,
        Some((LINK_ACCESS, 0)),
    )
}

/// [`resolve_link_in`] for `link` alone, as a stopped run would have left
/// it resolvable.
#[cfg(test)]
pub(super) fn resolve_link(link: &Path, sid: PSID) -> Result<(), AppContainerError> {
    let parent = link.parent().ok_or_else(|| AppContainerError::NotALink {
        path: link.to_path_buf(),
    })?;
    resolve_link_in(&open_link_parent(parent)?, link, sid)
}

/// What a run lets its identity reach outside its trees for as long as it
/// lasts.
struct RunWay {
    /// The directories it passes through, or lists, outermost first.
    traversed: Vec<PathBuf>,
    /// Those of `traversed` it lists.
    listable: std::collections::BTreeSet<PathBuf>,
    /// The links it resolves.
    links: Vec<PathBuf>,
}

impl RunWay {
    /// The way `args`'s run takes, for `user_sid`. A directory the sandbox
    /// setup lets every run pass through isn't on it; its capability goes
    /// into `capabilities` instead.
    fn of(
        args: &HelperArgs,
        user_sid: &str,
        capabilities: &mut Vec<CapabilitySid>,
    ) -> Result<Self, AppContainerError> {
        // A granted file needs its directories stat-able as much as a
        // granted directory does: a workspace folder granted entry by entry
        // holds files whose parent isn't granted itself.
        let granted: Vec<(PathBuf, bool)> = args
            .readable_dirs
            .iter()
            .chain(&args.writable_dirs)
            .chain(&args.best_effort_readable_dirs)
            .filter_map(|path| {
                let metadata = std::fs::symlink_metadata(path).ok()?;
                if is_link(&metadata) || !(metadata.is_dir() || metadata.is_file()) {
                    return None;
                }
                Some((path.canonicalize().ok()?, metadata.is_dir()))
            })
            .collect();
        let trees: HashSet<&Path> = granted
            .iter()
            .filter(|(_, is_dir)| *is_dir)
            .map(|(path, _)| path.as_path())
            .collect();
        // The directories outside every tree on the way to a granted path.
        // Each collected one has every ancestor outside the trees collected
        // too, so a climb stops at the first it meets, and a path whose
        // parent is collected lies outside the trees unless it is one.
        let mut ancestors = std::collections::BTreeSet::<PathBuf>::new();
        let collect = |directory: &Path, ancestors: &mut std::collections::BTreeSet<PathBuf>| {
            let fresh = directory
                .ancestors()
                .take_while(|ancestor| !ancestors.contains(*ancestor))
                .count();
            // Those at or below the outermost tree among them are inside it.
            let outside_from = directory
                .ancestors()
                .take(fresh)
                .enumerate()
                .filter(|(_, ancestor)| trees.contains(ancestor))
                .last()
                .map_or(0, |(at, _)| at + 1);
            for ancestor in directory.ancestors().take(fresh).skip(outside_from) {
                ancestors.insert(ancestor.to_path_buf());
            }
        };
        let outside_trees = |path: &Path, ancestors: &std::collections::BTreeSet<PathBuf>| {
            !trees.contains(path)
                && path
                    .parent()
                    .is_none_or(|parent| ancestors.contains(parent))
        };
        for (path, _) in &granted {
            if let Some(parent) = path.parent() {
                collect(parent, &mut ancestors);
            }
        }
        // A directory inside a granted tree can list itself already.
        let mut listable = std::collections::BTreeSet::new();
        for path in &args.listable_dirs {
            let Ok(metadata) = std::fs::symlink_metadata(path) else {
                continue;
            };
            if is_link(&metadata) || !metadata.is_dir() {
                continue;
            }
            let Ok(path) = path.canonicalize() else {
                continue;
            };
            if let Some(parent) = path.parent() {
                collect(parent, &mut ancestors);
            }
            if outside_trees(&path, &ancestors) {
                listable.insert(path);
            }
        }
        // A link inside a granted tree is the tree's to grant, and one that
        // is gone gets nothing when the run comes to it. The link itself is
        // never made canonical: that would follow it. Its parent is, once
        // for all the links in it.
        let mut parents: HashMap<&Path, Option<PathBuf>> = HashMap::new();
        let mut links = std::collections::BTreeSet::new();
        for link in &args.readable_links {
            let (Some(parent), Some(name)) = (link.parent(), link.file_name()) else {
                continue;
            };
            let parent = parents.entry(parent).or_insert_with(|| {
                let parent = parent.canonicalize().ok()?;
                collect(&parent, &mut ancestors);
                ancestors.contains(&parent).then_some(parent)
            });
            if let Some(parent) = parent {
                let link = parent.join(name);
                if !trees.contains(link.as_path()) {
                    links.insert(link);
                }
            }
        }
        let links: Vec<PathBuf> = links.into_iter().collect();
        let mut traversed = Vec::new();
        for path in ancestors {
            if listable.contains(&path) {
                continue;
            }
            let entry = grant_for(&path, Permission::Metadata, user_sid)?;
            if entry.configured {
                capabilities.push(capability_sid(&entry.capability_name)?);
            } else if !packages_can_traverse(&path)? {
                traversed.push(path);
            }
        }
        // The listing is the run's own, whatever passing through the
        // directory takes, and comes off with the run's other access.
        traversed.extend(listable.iter().cloned());
        Ok(Self {
            traversed,
            listable,
            links,
        })
    }
}

impl Drop for PreparedAccess<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

/// Works out what a run's AppContainer needs beyond its trees and sets it.
/// `before_run_access` gets the directories outside those trees the run is
/// about to let its identity pass through, and the links it is about to
/// let it resolve, before any is changed.
pub(super) fn prepare<'a>(
    args: &HelperArgs,
    invocation: &'a SidGuard,
    before_run_access: impl FnOnce(&[PathBuf], &[PathBuf]) -> Result<(), AppContainerError>,
) -> Result<PreparedAccess<'a>, AppContainerError> {
    let user_sid = current_user_sid()?;
    let mut access = PreparedAccess::new(invocation);
    let way = RunWay::of(args, &user_sid, &mut access.capabilities)?;
    // A directory this user can't change stops the run before anything
    // is recorded or set, so the record names exactly what is then set.
    if let Some(path) = way
        .traversed
        .iter()
        .find(|path| !can_change_permissions(path))
    {
        return Err(AppContainerError::SetupRequired { path: path.clone() });
    }
    before_run_access(&way.traversed, &way.links)?;
    for path in way.traversed {
        let access_mask = if way.listable.contains(&path) {
            LIST_ACCESS
        } else {
            METADATA_ACCESS
        };
        update_ace(&path, invocation.0, Some((access_mask, 0)))
            .map_err(|_| AppContainerError::SetupRequired { path: path.clone() })?;
        access.temporary.push(path);
    }
    access.resolve_links(&way.links)?;
    let protected_paths: Vec<_> = args
        .secret_read_denied_paths
        .iter()
        .filter_map(|path| path.canonicalize().ok())
        .collect();
    for tool in &args.best_effort_readable_dirs {
        if !std::fs::symlink_metadata(tool)
            .is_ok_and(|metadata| metadata.is_dir() && !is_link(&metadata))
        {
            continue;
        }
        let entry = match tool
            .canonicalize()
            .map_err(|error| failure(error.to_string()))
            .and_then(|canonical| grant_for(&canonical, Permission::ToolReadExecute, &user_sid))
        {
            Ok(entry) => entry,
            // A tool directory this user can't open can't be checked for a
            // capability either: it goes without, and the grant that
            // follows reports it if the script fails.
            Err(error) => {
                tracing::debug!(path = %tool.display(), "skip tool capability: {error}");
                continue;
            }
        };
        // A tool capability can authorize reads independently of the deny
        // for this invocation's SID. Exclude both ancestors and descendants
        // of protected paths from the capability set.
        if entry.configured
            && !protected_paths
                .iter()
                .any(|path| path.starts_with(&entry.path) || entry.path.starts_with(path))
        {
            access.configured_tools.insert(entry.path.clone());
            access
                .capabilities
                .push(capability_sid(&entry.capability_name)?);
        }
    }
    Ok(access)
}

/// Fails unless this thread can open `path` to change its permissions.
pub(super) fn require_changeable(path: &Path) -> Result<(), AppContainerError> {
    open_permissions(path, true).map(|_| ())
}

/// Whether this thread can open `path` to change its permissions.
pub(super) fn can_change_permissions(path: &Path) -> bool {
    require_changeable(path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{GetSecurityDescriptorControl, SE_DACL_PROTECTED};

    #[test]
    fn metadata_grants_do_not_inherit_and_removal_preserves_other_capabilities() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path();
        let first = grant_for(path, Permission::Metadata, &current_user_sid().unwrap()).unwrap();
        let other = grant_for(path, Permission::Metadata, "S-1-5-21-1-2-3-1001").unwrap();
        let first_sid = capability_sid(&first.capability_name).unwrap();
        let other_sid = capability_sid(&other.capability_name).unwrap();
        let (parent, _) = open_permissions(path, false).unwrap();
        let (_, old_descriptor) = read_dacl(&parent, path).unwrap();
        let mut old_control = 0;
        let mut revision = 0;
        // SAFETY: the descriptor is live and both out parameters are correctly typed.
        assert_ne!(
            unsafe {
                GetSecurityDescriptorControl(
                    old_descriptor.as_raw(),
                    &mut old_control,
                    &mut revision,
                )
            },
            0
        );
        update_ace(path, first_sid.raw(), Some((METADATA_ACCESS, 0))).unwrap();
        update_ace(path, other_sid.raw(), Some((METADATA_ACCESS, 0))).unwrap();
        let child_path = path.join("unrelated.txt");
        std::fs::write(&child_path, "private content").unwrap();
        let (child, _) = open_permissions(&child_path, false).unwrap();
        assert!(!has_grant(&child, &child_path, first_sid.raw(), METADATA_ACCESS, 0).unwrap());
        assert!(has_grant(&parent, path, first_sid.raw(), METADATA_ACCESS, 0).unwrap());
        update_ace(path, first_sid.raw(), None).unwrap();
        assert!(!has_grant(&parent, path, first_sid.raw(), METADATA_ACCESS, 0).unwrap());
        assert!(has_grant(&parent, path, other_sid.raw(), METADATA_ACCESS, 0).unwrap());
        let (_, new_descriptor) = read_dacl(&parent, path).unwrap();
        let mut new_control = 0;
        // SAFETY: the descriptor is live and both out parameters are correctly typed.
        assert_ne!(
            unsafe {
                GetSecurityDescriptorControl(
                    new_descriptor.as_raw(),
                    &mut new_control,
                    &mut revision,
                )
            },
            0
        );
        assert_eq!(
            old_control & SE_DACL_PROTECTED,
            new_control & SE_DACL_PROTECTED
        );
    }

    /// A store entry's dependency link `entry\node_modules\@scope\dependency`
    /// below `root`, and the folder beside the entry it leads to.
    fn store_link(root: &Path) -> (PathBuf, PathBuf) {
        let target = root.join("dependency");
        let scope = root.join("entry").join("node_modules").join("@scope");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::create_dir_all(&scope).unwrap();
        std::fs::write(target.join("index.js"), "module.exports = 1;").unwrap();
        let link = scope.join("dependency");
        super::super::tests::make_junction(&link, &target);
        (link, target)
    }

    /// Makes `link` a junction to `target`, the directory `target` names,
    /// without starting a process, for tests that need thousands.
    fn junction(link: &Path, target: &Path) {
        std::fs::create_dir(link).unwrap();
        let mut substitute: Vec<u16> = target
            .canonicalize()
            .unwrap()
            .as_os_str()
            .encode_wide()
            .collect();
        substitute[1] = b'?' as u16;
        let mut data = Vec::with_capacity(20 + substitute.len() * 2);
        data.extend_from_slice(&0xa000_0003u32.to_le_bytes());
        data.extend_from_slice(&((8 + (substitute.len() + 2) * 2) as u16).to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        for value in [
            0,
            (substitute.len() * 2) as u16,
            ((substitute.len() + 1) * 2) as u16,
            0,
        ] {
            data.extend_from_slice(&value.to_le_bytes());
        }
        for unit in substitute {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        data.extend_from_slice(&[0, 0, 0, 0]);
        let wide = to_wide_with_nul(link.as_os_str());
        // SAFETY: the path is terminated and no handle is inherited.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE, "{}", link.display());
        let handle = HandleGuard(raw);
        let mut returned = 0;
        // SAFETY: the reparse buffer and the output count live through the call.
        let set = unsafe {
            windows_sys::Win32::System::IO::DeviceIoControl(
                handle.as_raw(),
                0x000900a4,
                data.as_ptr().cast(),
                data.len() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        };
        assert_ne!(set, 0, "{}", link.display());
    }

    #[test]
    #[ignore = "times the helper on a runner of its own; release verification runs it"]
    fn a_run_finds_its_way_to_thousands_of_links_in_one_folder_in_time_linear_in_their_number() {
        let root = tempfile::tempdir().unwrap();
        let (first, target) = store_link(root.path());
        let folder = first.parent().unwrap().to_path_buf();
        let mut links = vec![first];
        for index in 1..10_000 {
            let link = folder.join(format!("dependency-{index:05}"));
            junction(&link, &target);
            links.push(link);
        }
        let mut args = crate::helper_protocol::parse_argv(
            [
                "--protocol-version",
                &crate::helper_protocol::PROTOCOL_VERSION.to_string(),
                "--appcontainer-name",
                "LpmRunWayManyTest",
                "--stdio-stdin",
                "null",
                "--stdio-stdout",
                "null",
                "--stdio-stderr",
                "null",
                "--",
                "cmd.exe",
            ]
            .into_iter()
            .map(std::ffi::OsString::from),
        )
        .unwrap();
        args.readable_links = links;
        let user = current_user_sid().unwrap();

        let started = std::time::Instant::now();
        let way = RunWay::of(&args, &user, &mut Vec::new()).unwrap();
        let elapsed = started.elapsed();

        eprintln!("10,000 links in one folder: the run's way found in {elapsed:?}");
        assert_eq!(way.links.len(), 10_000);
        // Tens of milliseconds when the folder is looked at once; seconds
        // when each link climbs the folder's ancestors again.
        assert!(
            elapsed < std::time::Duration::from_millis(300),
            "finding the way to 10,000 links in one folder took {elapsed:?}"
        );
    }

    #[test]
    fn a_run_records_the_links_it_will_resolve_before_it_grants_any() {
        let root = tempfile::tempdir().unwrap();
        let (link, _) = store_link(root.path());
        let mut args = crate::helper_protocol::parse_argv(
            [
                "--protocol-version",
                &crate::helper_protocol::PROTOCOL_VERSION.to_string(),
                "--appcontainer-name",
                "LpmRunLinkOrderTest",
                "--stdio-stdin",
                "null",
                "--stdio-stdout",
                "null",
                "--stdio-stderr",
                "null",
                "--",
                "cmd.exe",
            ]
            .into_iter()
            .map(std::ffi::OsString::from),
        )
        .unwrap();
        args.readable_links = vec![link.clone()];
        let sid = derive_appcontainer_sid("LpmRunLinkOrderTest").unwrap();
        let mut recorded = None;

        let prepared = prepare(&args, &sid, |_, links| {
            recorded = Some((links.to_vec(), link_grants(&link, sid.0, LINK_ACCESS)));
            Err(AppContainerError::Setup {
                reason: "the record can't be written".into(),
            })
        });

        if let (Err(AppContainerError::SetupRequired { path }), None) = (&prepared, &recorded) {
            eprintln!(
                "skipping: without the sandbox setup this account can't pass through {}",
                path.display()
            );
            return;
        }
        assert!(
            matches!(prepared, Err(AppContainerError::Setup { .. })),
            "a run that can't record its access sets none"
        );
        let canonical = link
            .parent()
            .unwrap()
            .canonicalize()
            .unwrap()
            .join("dependency");
        assert_eq!(
            recorded,
            Some((vec![canonical], false)),
            "the link is named before it is granted"
        );
        assert!(!link_grants(&link, sid.0, LINK_ACCESS));
    }

    #[test]
    fn a_run_leaves_a_link_s_dacl_as_stored_when_its_folder_hands_down_the_same_entries() {
        use super::super::tests::{keep_from_before_auto_inheritance, stored_dacl};
        let root = tempfile::tempdir().unwrap();
        let (link, _) = store_link(root.path());
        keep_from_before_auto_inheritance(&[link.parent().unwrap(), &link]);
        let before = stored_dacl(&link);
        let sid = derive_appcontainer_sid("LpmRunKeptLinkTest").unwrap();
        let mut access = PreparedAccess::new(&sid);

        access.resolve_links(std::slice::from_ref(&link)).unwrap();
        let resolvable = stored_dacl(&link);
        access.release();

        assert_eq!(stored_dacl(&link), before, "while resolvable: {resolvable}");
    }

    #[test]
    fn a_run_leaves_a_directory_it_passes_through_or_lists_as_stored_when_its_parent_hands_down_the_same_entries()
     {
        use super::super::tests::{keep_from_before_auto_inheritance, stored_dacl};
        let sid = derive_appcontainer_sid("LpmRunKeptDirectoryTest").unwrap();
        for access in [METADATA_ACCESS, LIST_ACCESS] {
            let root = tempfile::tempdir().unwrap();
            let directory = root.path().join("passed");
            std::fs::create_dir(&directory).unwrap();
            keep_from_before_auto_inheritance(&[root.path(), &directory]);
            let before = stored_dacl(&directory);

            update_ace(&directory, sid.0, Some((access, 0))).unwrap();
            let open = stored_dacl(&directory);
            update_ace(&directory, sid.0, None).unwrap();

            assert_eq!(
                stored_dacl(&directory),
                before,
                "access {access:#x}, while open: {open}"
            );
        }
    }

    #[test]
    fn denying_a_secret_and_taking_the_denial_back_leaves_its_dacl_as_stored_when_its_folder_hands_down_the_same_entries()
     {
        use super::super::tests::{keep_from_before_auto_inheritance, stored_dacl};
        let root = tempfile::tempdir().unwrap();
        let secret = root.path().join(".env");
        std::fs::write(&secret, "TOKEN=1").unwrap();
        keep_from_before_auto_inheritance(&[root.path(), &secret]);
        let before = stored_dacl(&secret);
        let sid = derive_appcontainer_sid("LpmRunKeptSecretTest").unwrap();

        deny_appcontainer_read(&secret, sid.0).unwrap();
        let denied = stored_dacl(&secret);
        remove_appcontainer_read_deny(&secret, sid.0).unwrap();

        assert_eq!(stored_dacl(&secret), before, "while denied: {denied}");
    }

    #[test]
    fn a_listed_link_is_resolvable_for_the_run_and_what_it_leads_to_gets_nothing() {
        let root = tempfile::tempdir().unwrap();
        let (link, target) = store_link(root.path());
        let target_before = (aces(&target), aces(&target.join("index.js")));
        let sid = derive_appcontainer_sid("LpmRunLinkTest").unwrap();
        let mut access = PreparedAccess::new(&sid);

        access.resolve_links(std::slice::from_ref(&link)).unwrap();

        assert!(
            link_grants(&link, sid.0, LINK_ACCESS),
            "Node stats a link and reads where it leads before it reads through it"
        );
        assert_eq!(
            (aces(&target), aces(&target.join("index.js"))),
            target_before,
            "the grant stops at the link"
        );
    }

    #[test]
    fn a_run_passes_over_a_listed_link_that_is_gone_or_no_longer_a_link() {
        let root = tempfile::tempdir().unwrap();
        let (first, target) = store_link(root.path());
        let second = first.with_file_name("second");
        super::super::tests::make_junction(&second, &target);
        let plain = first.with_file_name("plain");
        std::fs::create_dir(&plain).unwrap();
        let plain_before = aces(&plain);
        let gone = first.with_file_name("gone");
        let sid = derive_appcontainer_sid("LpmRunNoLinkTest").unwrap();
        let mut access = PreparedAccess::new(&sid);

        let resolved = access.resolve_links(&[first.clone(), gone, plain.clone(), second.clone()]);

        assert!(resolved.is_ok(), "{resolved:?}");
        assert!(
            link_grants(&first, sid.0, LINK_ACCESS) && link_grants(&second, sid.0, LINK_ACCESS)
        );
        assert_eq!(aces(&plain), plain_before, "what isn't a link gets nothing");
        assert_eq!(access.release(), (Vec::new(), vec![second, first]));
    }

    #[test]
    fn a_run_that_ends_counts_a_link_that_is_gone_as_taken_back() {
        let root = tempfile::tempdir().unwrap();
        let (link, _) = store_link(root.path());
        let sid = derive_appcontainer_sid("LpmRunLinkGoneTest").unwrap();
        let mut access = PreparedAccess::new(&sid);
        resolve_link(&link, sid.0).unwrap();
        access.links.push(link.clone());
        std::fs::remove_dir(&link).unwrap();

        let (_, released) = access.release();

        assert_eq!(
            released,
            [link],
            "a link that is gone holds nothing of the run, so its record can go"
        );
    }

    #[test]
    fn a_run_that_ends_takes_its_access_off_the_links_it_resolved() {
        let root = tempfile::tempdir().unwrap();
        let (link, _) = store_link(root.path());
        let sid = derive_appcontainer_sid("LpmRunLinkEndTest").unwrap();
        let mut access = PreparedAccess::new(&sid);
        resolve_link(&link, sid.0).unwrap();
        access.links.push(link.clone());
        assert!(link_grants(&link, sid.0, LINK_ACCESS));

        let (_, released) = access.release();

        assert!(
            !link_grants(&link, sid.0, LINK_ACCESS),
            "the run's access to the link comes off when it ends"
        );
        assert_eq!(released, [link]);
    }

    #[test]
    fn a_run_passes_through_the_directories_above_a_listed_link_that_no_tree_holds() {
        let root = tempfile::tempdir().unwrap();
        let (link, target) = store_link(root.path());
        let tree = root.path().join("tree");
        std::fs::create_dir_all(tree.join("node_modules")).unwrap();
        let inside = tree.join("node_modules").join("dependency");
        super::super::tests::make_junction(&inside, &target);
        let mut args = crate::helper_protocol::parse_argv(
            [
                "--protocol-version",
                &crate::helper_protocol::PROTOCOL_VERSION.to_string(),
                "--appcontainer-name",
                "LpmRunWayTest",
                "--stdio-stdin",
                "null",
                "--stdio-stdout",
                "null",
                "--stdio-stderr",
                "null",
                "--readable-dir",
                tree.to_str().unwrap(),
                "--",
                "cmd.exe",
            ]
            .into_iter()
            .map(std::ffi::OsString::from),
        )
        .unwrap();
        args.readable_links = vec![
            link.clone(),
            inside,
            root.path().join("gone").join("dependency"),
        ];

        let way = RunWay::of(&args, &current_user_sid().unwrap(), &mut Vec::new()).unwrap();

        let scope = link.parent().unwrap().canonicalize().unwrap();
        assert_eq!(
            way.links,
            [scope.join("dependency")],
            "a link inside a tree is the tree's to grant, and one whose folder is gone needs nothing"
        );
        let node_modules = scope.parent().unwrap();
        for directory in [&scope, node_modules, node_modules.parent().unwrap()] {
            assert!(
                way.traversed.iter().any(|traversed| traversed == directory),
                "{} is on the way to the link: {:?}",
                directory.display(),
                way.traversed
            );
        }
        assert!(
            !way.traversed
                .contains(&tree.canonicalize().unwrap().join("node_modules")),
            "{:?}",
            way.traversed
        );
    }

    fn inheritance_of(path: &Path) -> DaclInheritance {
        let (handle, _) = open_permissions(path, false).unwrap();
        let (_, descriptor) = read_dacl(&handle, path).unwrap();
        DaclInheritance::of(&descriptor).unwrap()
    }

    /// Writes `path`'s DACL back as it is, marked to inherit as `inheritance` says.
    fn mark_inheritance(path: &Path, inheritance: DaclInheritance) {
        let (handle, _) = open_permissions(path, true).unwrap();
        let (acl, _descriptor) = read_dacl(&handle, path).unwrap();
        write_dacl(&handle, path, acl, inheritance, Rewrite::Own).unwrap();
        assert_eq!(inheritance_of(path), inheritance);
    }

    #[test]
    fn a_permission_change_leaves_how_the_object_inherits() {
        let user = current_user_sid().unwrap();
        for bits in [
            0,
            SE_DACL_AUTO_INHERITED,
            SE_DACL_PROTECTED,
            SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED,
        ] {
            let inheritance = DaclInheritance(bits);
            let temporary = tempfile::tempdir().unwrap();
            let directory = temporary.path().join("directory");
            std::fs::create_dir(&directory).unwrap();
            let file = directory.join(".env");
            std::fs::write(&file, "private content").unwrap();
            let capability = grant_for(&directory, Permission::Metadata, &user).unwrap();
            let sid = capability_sid(&capability.capability_name).unwrap();
            mark_inheritance(&directory, inheritance);
            mark_inheritance(&file, inheritance);

            update_ace(&directory, sid.raw(), Some((METADATA_ACCESS, 0))).unwrap();
            assert_eq!(inheritance_of(&directory), inheritance, "a grant");
            update_ace(&directory, sid.raw(), None).unwrap();
            assert_eq!(inheritance_of(&directory), inheritance, "its removal");

            GrantTree::open(&directory)
                .unwrap()
                .grant_root(
                    sid.raw(),
                    (TOOL_ACCESS, Permission::ToolReadExecute.inheritance()),
                )
                .unwrap();
            assert_eq!(inheritance_of(&directory), inheritance, "a tree's grant");
            let (handle, _) = open_permissions(&directory, true).unwrap();
            let mut journal = Vec::new();
            remove_pinned_ace_saving(&handle, &directory, sid.raw(), &mut journal).unwrap();
            assert_eq!(journal.len(), 1);
            assert_eq!(inheritance_of(&directory), inheritance, "a saved removal");
            restore_saved(journal).unwrap();
            assert!(holds_ace(&handle, &directory, sid.raw()).unwrap());
            assert_eq!(inheritance_of(&directory), inheritance, "its undoing");

            deny_appcontainer_read(&file, sid.raw()).unwrap();
            assert_eq!(inheritance_of(&file), inheritance, "a denial");
            remove_appcontainer_read_deny(&file, sid.raw()).unwrap();
            assert_eq!(inheritance_of(&file), inheritance, "the denial's removal");
        }
    }

    /// The raw bytes of each ACE in `path`'s DACL, in order.
    fn aces(path: &Path) -> Vec<Vec<u8>> {
        let (handle, _) = open_permissions(path, false).unwrap();
        let (acl, _descriptor) = read_dacl(&handle, path).unwrap();
        // SAFETY: the DACL and its ACEs belong to the live descriptor.
        (0..u32::from(unsafe { (*acl).AceCount }))
            .map(|index| unsafe {
                let mut ace = ptr::null_mut();
                assert_ne!(GetAce(acl, index, &mut ace), 0);
                let header = ace as *const windows_sys::Win32::Security::ACE_HEADER;
                std::slice::from_raw_parts(ace.cast::<u8>(), usize::from((*header).AceSize))
                    .to_vec()
            })
            .collect()
    }

    /// What a script creates inside a tree it may write holds the tree's
    /// entry as one it inherited, on an object Windows keeps in step with
    /// its parent.
    #[test]
    fn a_removal_takes_an_entry_the_object_inherited_and_leaves_the_rest() {
        let user = current_user_sid().unwrap();
        let temporary = tempfile::tempdir().unwrap();
        let tree = temporary.path().join("tree");
        std::fs::create_dir(&tree).unwrap();
        let capability = grant_for(&tree, Permission::ToolReadExecute, &user).unwrap();
        let sid = capability_sid(&capability.capability_name).unwrap();
        let in_step = DaclInheritance(SE_DACL_AUTO_INHERITED);
        mark_inheritance(&tree, in_step);
        let earlier_file = tree.join("earlier.txt");
        std::fs::write(&earlier_file, "x").unwrap();
        let earlier_directory = tree.join("earlier");
        std::fs::create_dir(&earlier_directory).unwrap();
        GrantTree::open(&tree)
            .unwrap()
            .grant_root(
                sid.raw(),
                (TOOL_ACCESS, Permission::ToolReadExecute.inheritance()),
            )
            .unwrap();
        let file = tree.join("created.txt");
        std::fs::write(&file, "x").unwrap();
        let secret = tree.join(".env");
        std::fs::write(&secret, "x").unwrap();
        let directory = tree.join("created");
        std::fs::create_dir(&directory).unwrap();
        let holds = |path: &Path| {
            let (handle, _) = open_permissions(path, false).unwrap();
            holds_ace(&handle, path, sid.raw()).unwrap()
        };
        for created in [&file, &secret, &directory] {
            assert_eq!(inheritance_of(created), in_step, "{}", created.display());
            assert!(holds(created), "{}", created.display());
        }
        let sid_address = sid.raw() as usize;
        // SAFETY: both SIDs are valid for the comparison.
        let granted = move |ace: PSID| unsafe { EqualSid(ace, sid_address as PSID) != 0 };

        assert_eq!(remove_allowed_aces_where(&file, granted).unwrap(), 1);
        assert_eq!(aces(&file), aces(&earlier_file));
        assert_eq!(inheritance_of(&file), in_step);

        deny_appcontainer_read(&secret, sid.raw()).unwrap();
        assert!(!holds(&secret));
        remove_appcontainer_read_deny(&secret, sid.raw()).unwrap();
        assert_eq!(aces(&secret), aces(&earlier_file));
        assert_eq!(inheritance_of(&secret), in_step);

        let inherited = aces(&directory);
        let (handle, _) = open_permissions(&directory, true).unwrap();
        let mut journal = Vec::new();
        remove_pinned_ace_saving(&handle, &directory, sid.raw(), &mut journal).unwrap();
        assert_eq!(aces(&directory), aces(&earlier_directory));
        assert_eq!(inheritance_of(&directory), in_step, "a saved removal");
        restore_saved(journal).unwrap();
        assert_eq!(aces(&directory), inherited);
        assert_eq!(inheritance_of(&directory), in_step, "its undoing");
    }

    #[test]
    fn capabilities_are_bound_to_the_user_permission_path_and_directory_identity() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("tool");
        std::fs::create_dir(&path).unwrap();
        let user = current_user_sid().unwrap();
        let initial = grant_for(&path, Permission::Metadata, &user).unwrap();
        let tool = grant_for(&path, Permission::ToolReadExecute, &user).unwrap();
        let other_user = grant_for(&path, Permission::Metadata, "S-1-5-21-1-2-3-1001").unwrap();
        assert_ne!(initial.capability_name, tool.capability_name);
        assert_ne!(initial.capability_name, other_user.capability_name);
        std::fs::rename(&path, temporary.path().join("moved")).unwrap();
        std::fs::create_dir(&path).unwrap();
        let replacement = grant_for(&path, Permission::Metadata, &user).unwrap();
        assert_ne!(initial.identity, replacement.identity);
        assert_ne!(initial.capability_name, replacement.capability_name);
    }

    /// `C:\Program Files` lets every AppContainer traverse it, and is
    /// owned by TrustedInstaller, so administrators can't change it.
    #[test]
    fn preview_leaves_out_ancestors_every_app_container_can_traverse() {
        let temporary = tempfile::tempdir().unwrap();
        let open = temporary.path().join("open");
        let project = open.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let mut buffer = vec![0; 64];
        let packages = build_capability_attr(WinBuiltinAnyPackageSid, &mut buffer).unwrap();
        update_ace(&open, packages.Sid, Some((METADATA_ACCESS, 0))).unwrap();

        let plan = preview(&project, &[], None).unwrap();

        let open = canonical_directory(&open).unwrap();
        assert!(
            !plan.grants.iter().any(|grant| grant.path == open),
            "{:?}",
            plan.grants
        );
        let parent = canonical_directory(temporary.path()).unwrap();
        assert_eq!(
            plan.grants.iter().any(|grant| grant.path == parent),
            !packages_can_traverse(&parent).unwrap()
        );

        // A grant an earlier setup made there stays in the plan, so
        // `--remove` still takes it away.
        let user = current_user_sid().unwrap();
        let earlier = grant_for(&open, Permission::Metadata, &user).unwrap();
        let sid = capability_sid(&earlier.capability_name).unwrap();
        update_ace(&open, sid.raw(), Some((METADATA_ACCESS, 0))).unwrap();
        let plan = preview(&project, &[], None).unwrap();
        assert!(
            plan.grants
                .iter()
                .any(|grant| grant.path == open && grant.configured),
            "{:?}",
            plan.grants
        );
    }

    /// Makes `path` a directory this process can read but not change, as
    /// `C:\Program Files` is to an administrator, while it runs without
    /// privileges.
    fn unchangeable_directory(path: &Path) {
        std::fs::create_dir(path).unwrap();
        lock_directory_for_test(path);
    }

    #[test]
    fn setup_changes_nothing_when_one_directory_cannot_be_changed() {
        let temporary = tempfile::tempdir().unwrap();
        let first = temporary.path().join("first");
        std::fs::create_dir(&first).unwrap();
        let locked = temporary.path().join("locked");
        unchangeable_directory(&locked);
        let user = current_user_sid().unwrap();
        let plan = Plan {
            grants: vec![
                grant_for(&first, Permission::Metadata, &user).unwrap(),
                grant_for(&locked, Permission::Metadata, &user).unwrap(),
            ],
            user_sid: user.clone(),
        };

        let error = without_privileges(|| apply_plan(&plan, false))
            .unwrap_err()
            .to_string();

        assert!(error.contains("cannot update permissions for"), "{error}");
        assert!(error.contains("Nothing was changed"), "{error}");
        assert!(
            !grant_for(&first, Permission::Metadata, &user)
                .unwrap()
                .configured
        );
        std::fs::remove_dir(&locked).unwrap();
    }

    #[test]
    fn setup_that_stops_partway_puts_back_what_it_changed() {
        let temporary = tempfile::tempdir().unwrap();
        let first = temporary.path().join("first");
        let tool = temporary.path().join("tool");
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&tool).unwrap();
        // Entries are listed in name order, so the walk grants this file
        // before it stops at the hard link.
        let granted = tool.join("a-granted.txt");
        std::fs::write(&granted, "tool").unwrap();
        let outside = temporary.path().join("outside.txt");
        std::fs::write(&outside, "private").unwrap();
        std::fs::hard_link(&outside, tool.join("z-linked.txt")).unwrap();
        let user = current_user_sid().unwrap();
        let plan = Plan {
            grants: vec![
                grant_for(&first, Permission::Metadata, &user).unwrap(),
                grant_for(&tool, Permission::ToolReadExecute, &user).unwrap(),
            ],
            user_sid: user.clone(),
        };

        let error = apply_plan(&plan, false).unwrap_err().to_string();

        assert!(error.contains("multiple hard links"), "{error}");
        assert!(error.contains("It put back what it had changed"), "{error}");
        assert_eq!(error.matches("setup failed").count(), 1, "{error}");
        assert!(
            !grant_for(&first, Permission::Metadata, &user)
                .unwrap()
                .configured
        );
        let sid = capability_sid(&plan.grants[1].capability_name).unwrap();
        for path in [&tool, &granted] {
            let (handle, _) = open_permissions(path, false).unwrap();
            assert!(
                !has_grant(&handle, path, sid.raw(), TOOL_ACCESS, 0).unwrap(),
                "{}",
                path.display()
            );
        }
    }

    /// A removal that stops partway puts back what it took away and nothing
    /// more: a file in a tool tree that held no entry for the tool's
    /// capability, such as one its owner kept from it, still holds none,
    /// rather than gaining one as granting the tree again would give it.
    #[test]
    fn a_removal_that_stops_puts_back_only_what_it_took() {
        let temporary = tempfile::tempdir().unwrap();
        let first = temporary.path().join("first");
        std::fs::create_dir(&first).unwrap();
        let open = first.join("a-open.txt");
        let kept_out = first.join("b-kept-out.txt");
        std::fs::write(&open, "tool").unwrap();
        std::fs::write(&kept_out, "private").unwrap();
        let second = temporary.path().join("second");
        std::fs::create_dir(&second).unwrap();
        let user = current_user_sid().unwrap();
        let plan = Plan {
            grants: vec![
                grant_for(&first, Permission::ToolReadExecute, &user).unwrap(),
                grant_for(&second, Permission::ToolReadExecute, &user).unwrap(),
            ],
            user_sid: user.clone(),
        };
        apply_plan(&plan, false).unwrap();
        let first_sid = capability_sid(&plan.grants[0].capability_name).unwrap();
        let output = std::process::Command::new("icacls.exe")
            .arg(&kept_out)
            .arg("/inheritance:d")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        update_ace(&kept_out, first_sid.raw(), None).unwrap();
        // The removal of the second tree stops at a directory it can't
        // change, after the first tree's removal went through.
        let locked = second.join("locked");
        std::fs::create_dir(&locked).unwrap();
        lock_directory_for_test(&locked);

        let error = without_privileges(|| apply_plan(&plan, true))
            .unwrap_err()
            .to_string();

        assert!(error.contains("It put back what it had changed"), "{error}");
        let holds = |path: &Path| {
            let (handle, _) = open_permissions(path, false).unwrap();
            holds_ace(&handle, path, first_sid.raw()).unwrap()
        };
        assert!(
            !holds(&kept_out),
            "the removal's undo granted a file it never held"
        );
        assert!(holds(&first));
        assert!(holds(&open));
        std::fs::remove_dir(&locked).unwrap();
    }

    /// Applying again walks the tree with the root's entry taken away; a
    /// walk that stops gives that entry back rather than leaving a tool
    /// that worked unusable.
    #[test]
    fn a_reapply_that_stops_keeps_the_tool_it_had() {
        let temporary = tempfile::tempdir().unwrap();
        let tool = temporary.path().join("tool");
        std::fs::create_dir(&tool).unwrap();
        std::fs::write(tool.join("a-tool.exe"), "tool").unwrap();
        let user = current_user_sid().unwrap();
        let plan = Plan {
            grants: vec![grant_for(&tool, Permission::ToolReadExecute, &user).unwrap()],
            user_sid: user.clone(),
        };
        apply_plan(&plan, false).unwrap();
        let outside = temporary.path().join("outside.txt");
        std::fs::write(&outside, "private").unwrap();
        std::fs::hard_link(&outside, tool.join("z-linked.txt")).unwrap();

        let error = apply_plan(&plan, false).unwrap_err().to_string();

        assert!(error.contains("It put back what it had changed"), "{error}");
        assert!(
            grant_for(&tool, Permission::ToolReadExecute, &user)
                .unwrap()
                .configured
        );
    }

    /// A removal walk passes a file with names outside the tree, and writes
    /// nothing to one it holds no grant on: a rewrite would drop the
    /// DACL's protected and auto-inherited flags.
    #[test]
    fn a_removal_leaves_a_hard_linked_file_it_never_granted_untouched() {
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo,
        };

        let temporary = tempfile::tempdir().unwrap();
        let tool = temporary.path().join("tool");
        std::fs::create_dir(&tool).unwrap();
        let outside = temporary.path().join("outside.txt");
        std::fs::write(&outside, "private").unwrap();
        let user = current_user_sid().unwrap();
        let output = std::process::Command::new("icacls.exe")
            .arg(&outside)
            .args(["/inheritance:d"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        std::fs::hard_link(&outside, tool.join("linked.txt")).unwrap();
        let descriptor = || {
            let (handle, _) = open_permissions(&outside, false).unwrap();
            let mut descriptor = ptr::null_mut();
            // SAFETY: the handle has READ_CONTROL and the output is initialized.
            let error = unsafe {
                GetSecurityInfo(
                    handle.as_raw(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut descriptor,
                )
            };
            assert_eq!(error, ERROR_SUCCESS);
            let _descriptor = LocalAllocGuard(descriptor.cast());
            let mut text = ptr::null_mut();
            // SAFETY: the descriptor is live; the string is LocalFree-owned.
            assert_ne!(
                unsafe {
                    ConvertSecurityDescriptorToStringSecurityDescriptorW(
                        descriptor,
                        1,
                        DACL_SECURITY_INFORMATION,
                        &mut text,
                        ptr::null_mut(),
                    )
                },
                0
            );
            let _text = LocalAllocGuard(text.cast());
            let length = (0..)
                .take_while(|&at| unsafe { *text.add(at) } != 0)
                .count();
            // SAFETY: the string has `length` initialized units.
            String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) })
        };
        let before = descriptor();
        assert!(before.starts_with("D:PAI"), "{before}");
        let entry = grant_for(&tool, Permission::ToolReadExecute, &user).unwrap();
        let sid = capability_sid(&entry.capability_name).unwrap();
        let (_parents, root) = pin_grant(&entry).unwrap();

        change_grant(&entry, &root, &sid, false).unwrap();

        assert_eq!(descriptor(), before);
    }

    #[test]
    fn preview_rejects_a_drive_root_as_a_readable_tool_tree() {
        let temporary = tempfile::tempdir().unwrap();
        let canonical = temporary.path().canonicalize().unwrap();
        let root = canonical.ancestors().last().unwrap().to_path_buf();
        let error = preview(temporary.path(), &[root], None).unwrap_err();
        assert!(
            error.to_string().contains("drive root cannot be approved"),
            "{error}"
        );
    }

    #[test]
    fn pinned_preview_refuses_replaced_roots_and_blocks_ancestor_rename() {
        let temporary = tempfile::tempdir().unwrap();
        let parent = temporary.path().join("parent");
        let root = parent.join("tool");
        std::fs::create_dir_all(&root).unwrap();
        let grant = grant_for(
            &root,
            Permission::ToolReadExecute,
            &current_user_sid().unwrap(),
        )
        .unwrap();
        let pins = pin_grant(&grant).unwrap();
        assert!(std::fs::rename(&parent, temporary.path().join("moved-parent")).is_err());
        assert!(std::fs::rename(&root, parent.join("moved-tool")).is_err());
        drop(pins);
        std::fs::rename(&root, parent.join("old-tool")).unwrap();
        std::fs::create_dir(&root).unwrap();
        assert!(pin_grant(&grant).is_err());
    }

    #[test]
    fn tool_walk_skips_junctions_and_rejects_hardlinked_files() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tool");
        let outside = temporary.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let secret = outside.join("private.txt");
        std::fs::write(&secret, "private").unwrap();
        let link = root.join("redirect");
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&outside)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let entry = grant_for(
            &root,
            Permission::ToolReadExecute,
            &current_user_sid().unwrap(),
        )
        .unwrap();
        let sid = capability_sid(&entry.capability_name).unwrap();
        let (_parents, root_target) = pin_grant(&entry).unwrap();
        walk::children(
            &root_target,
            &entry.path,
            sid.raw(),
            Some((TOOL_ACCESS, entry.permission.inheritance())),
        )
        .unwrap();
        let (file, _) = open_permissions(&secret, false).unwrap();
        assert!(!has_grant(&file, &secret, sid.raw(), TOOL_ACCESS, 0).unwrap());
        std::fs::hard_link(&secret, root.join("hardlink.txt")).unwrap();
        let error = walk::children(&root_target, &entry.path, sid.raw(), Some((TOOL_ACCESS, 0)))
            .unwrap_err();
        assert!(error.to_string().contains("multiple hard links"), "{error}");
    }

    #[test]
    fn a_tool_walk_lets_a_link_inside_be_resolved_without_reaching_what_it_leads_to() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tool");
        let outside = temporary.path().join("outside");
        std::fs::create_dir_all(root.join("node_modules")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let module = outside.join("index.js");
        std::fs::write(&module, "module.exports = 1;").unwrap();
        let link = root.join("node_modules").join("inner");
        super::super::tests::make_junction(&link, &outside);
        let outside_before = (aces(&outside), aces(&module));
        let entry = grant_for(
            &root,
            Permission::ToolReadExecute,
            &current_user_sid().unwrap(),
        )
        .unwrap();
        let sid = capability_sid(&entry.capability_name).unwrap();
        let (_parents, target) = pin_grant(&entry).unwrap();

        walk::children(
            &target,
            &entry.path,
            sid.raw(),
            Some((TOOL_ACCESS, entry.permission.inheritance())),
        )
        .unwrap();

        assert!(
            link_grants(&link, sid.raw(), LINK_ACCESS),
            "Node stats a link and reads where it leads before it reads through it"
        );
        assert_eq!(
            (aces(&outside), aces(&module)),
            outside_before,
            "the walk stops at the link"
        );
        // A removal saves what it replaces, as `--remove` does, to put it
        // back if a later step fails.
        let mut journal = Vec::new();
        walk::children_saving(&target, &entry.path, sid.raw(), None, Some(&mut journal)).unwrap();
        assert!(
            !link_grants(&link, sid.raw(), LINK_ACCESS),
            "removing the tool's access takes it off the link too"
        );
        restore_saved(journal).unwrap();
        assert!(
            link_grants(&link, sid.raw(), LINK_ACCESS),
            "undoing the removal puts the link's entry back"
        );
    }

    /// Makes the link `path` itself one the test process can read but not
    /// change while it runs `without_privileges`, as
    /// `lock_directory_for_test` does a directory.
    fn lock_link_for_test(path: &Path) {
        let user = current_user_sid().unwrap();
        let icacls = |args: &[&str]| {
            let output = std::process::Command::new("icacls.exe")
                .arg(path)
                .args(args)
                .arg("/L")
                .output()
                .unwrap();
            assert!(output.status.success(), "{args:?}: {output:?}");
        };
        icacls(&["/inheritance:d"]);
        icacls(&[
            "/remove:g",
            "*S-1-5-32-544",
            "*S-1-5-18",
            &format!("*{user}"),
        ]);
        icacls(&["/grant", &format!("*{user}:(RX)"), "*S-1-3-4:(RX)"]);
    }

    #[test]
    fn a_tool_walk_that_cannot_change_a_link_inside_says_so() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tool");
        let outside = temporary.path().join("outside");
        std::fs::create_dir_all(root.join("node_modules")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let link = root.join("node_modules").join("inner");
        super::super::tests::make_junction(&link, &outside);
        let entry = grant_for(
            &root,
            Permission::ToolReadExecute,
            &current_user_sid().unwrap(),
        )
        .unwrap();
        let sid = capability_sid(&entry.capability_name).unwrap();
        let (_parents, target) = pin_grant(&entry).unwrap();
        walk::children(
            &target,
            &entry.path,
            sid.raw(),
            Some((TOOL_ACCESS, entry.permission.inheritance())),
        )
        .unwrap();
        lock_link_for_test(&link);

        let removed = without_privileges(|| walk::children(&target, &entry.path, sid.raw(), None));

        assert!(
            matches!(removed, Err(AppContainerError::WriteDacl { .. })),
            "a removal that leaves the tool's entry on a link mustn't report success: {removed:?}"
        );
        assert!(link_grants(&link, sid.raw(), LINK_ACCESS));
    }

    #[test]
    fn a_tool_approved_before_its_links_could_be_resolved_needs_applying_again() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tool");
        std::fs::create_dir_all(root.join("node_modules")).unwrap();
        std::fs::create_dir(root.join("real")).unwrap();
        let link = root.join("node_modules").join("inner");
        super::super::tests::make_junction(&link, &root.join("real"));
        let user = current_user_sid().unwrap();
        let entry = grant_for(&root, Permission::ToolReadExecute, &user).unwrap();
        let sid = capability_sid(&entry.capability_name).unwrap();
        let (_parents, target) = pin_grant(&entry).unwrap();
        let tool_grant = Some((TOOL_ACCESS, entry.permission.inheritance()));
        walk::children(&target, &entry.path, sid.raw(), tool_grant).unwrap();
        update_pinned_ace(&target.handle, &entry.path, sid.raw(), tool_grant).unwrap();
        let tool = || {
            preview_paths(&[], std::slice::from_ref(&root), Some(&user))
                .unwrap()
                .grants
                .into_iter()
                .find(|grant| grant.permission == Permission::ToolReadExecute)
                .unwrap()
        };
        let applied = tool();
        // An earlier release's approval skipped every link.
        // SAFETY: both SIDs are valid for the comparison.
        remove_allowed_link_aces_where(&link, |ace| unsafe { EqualSid(ace, sid.raw()) != 0 })
            .unwrap();

        let earlier = tool();

        assert!(applied.configured && !applied.links_need_apply);
        assert!(
            !earlier.configured && earlier.links_need_apply,
            "a link inside can't be resolved until the tool is applied again"
        );
    }

    #[test]
    fn tool_permissions_apply_idempotently_and_remove_without_granting_writes() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tool");
        let child = root.join("bin");
        std::fs::create_dir_all(&child).unwrap();
        let file_path = child.join("tool.exe");
        std::fs::write(&file_path, "tool").unwrap();
        let user = current_user_sid().unwrap();
        let entry = grant_for(&root, Permission::ToolReadExecute, &user).unwrap();
        let sid = capability_sid(&entry.capability_name).unwrap();
        let (_parents, handle) = pin_grant(&entry).unwrap();
        for _ in 0..2 {
            walk::children(
                &handle,
                &entry.path,
                sid.raw(),
                Some((TOOL_ACCESS, entry.permission.inheritance())),
            )
            .unwrap();
            update_pinned_ace(
                &handle.handle,
                &entry.path,
                sid.raw(),
                Some((TOOL_ACCESS, entry.permission.inheritance())),
            )
            .unwrap();
        }
        assert!(
            grant_for(&root, Permission::ToolReadExecute, &user)
                .unwrap()
                .configured
        );
        let (file, _) = open_permissions(&file_path, false).unwrap();
        assert!(has_grant(&file, &file_path, sid.raw(), TOOL_ACCESS, 0).unwrap());
        assert!(!has_grant(&file, &file_path, sid.raw(), FILE_GENERIC_WRITE, 0).unwrap());
        update_pinned_ace(&handle.handle, &entry.path, sid.raw(), None).unwrap();
        walk::children(&handle, &entry.path, sid.raw(), None).unwrap();
        assert!(
            !grant_for(&root, Permission::ToolReadExecute, &user)
                .unwrap()
                .configured
        );
        assert!(!has_grant(&file, &file_path, sid.raw(), TOOL_ACCESS, 0).unwrap());
    }

    #[test]
    fn preview_refuses_a_tool_beneath_a_junction_ancestor() {
        let temporary = tempfile::tempdir().unwrap();
        let outside = temporary.path().join("outside");
        std::fs::create_dir_all(outside.join("tool")).unwrap();
        let link = temporary.path().join("redirect");
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&outside)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            grant_for(
                &link.join("tool"),
                Permission::ToolReadExecute,
                &current_user_sid().unwrap()
            )
            .is_err(),
            "preview must not turn a junction path into approval of its target"
        );
    }

    #[test]
    fn tool_permission_walk_covers_multiple_directory_batches_and_restarts_on_removal() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tool");
        let nested = root.join("bin").join("Unicode tools λ");
        std::fs::create_dir_all(&nested).unwrap();
        let paths: Vec<_> = (0..700)
            .map(|index| root.join(format!("tool-{index:04}-with-a-long-name.exe")))
            .chain([nested.join("工具.exe")])
            .collect();
        for path in &paths {
            std::fs::write(path, "tool").unwrap();
        }
        let entry = grant_for(
            &root,
            Permission::ToolReadExecute,
            &current_user_sid().unwrap(),
        )
        .unwrap();
        let sid = capability_sid(&entry.capability_name).unwrap();
        let (_parents, target) = pin_grant(&entry).unwrap();
        for configured in [true, false] {
            walk::children(
                &target,
                &entry.path,
                sid.raw(),
                configured.then_some((TOOL_ACCESS, 0)),
            )
            .unwrap();
            for path in &paths {
                let (file, _) = open_permissions(path, false).unwrap();
                assert_eq!(
                    has_grant(&file, path, sid.raw(), TOOL_ACCESS, 0).unwrap(),
                    configured,
                    "{}",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn setup_does_not_grant_outside_files_after_in_place_junction_conversion() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tool");
        let outside = temporary.path().join("outside");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let secret = outside.join("private.txt");
        std::fs::write(&secret, "private").unwrap();
        let entry = grant_for(
            &root,
            Permission::ToolReadExecute,
            &current_user_sid().unwrap(),
        )
        .unwrap();
        let (_parents, root_target) = pin_grant(&entry).unwrap();
        let substitute = outside
            .canonicalize()
            .unwrap()
            .as_os_str()
            .encode_wide()
            .collect::<Vec<_>>();
        let mut substitute = substitute;
        substitute[1] = b'?' as u16;
        let data_length = 8 + (substitute.len() + 2) * 2;
        let mut data = Vec::new();
        data.extend_from_slice(&0xa0000003u32.to_le_bytes());
        data.extend_from_slice(&(data_length as u16).to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        for value in [
            0,
            (substitute.len() * 2) as u16,
            ((substitute.len() + 1) * 2) as u16,
            0,
        ] {
            data.extend_from_slice(&value.to_le_bytes());
        }
        for unit in substitute {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        data.extend_from_slice(&[0, 0, 0, 0]);
        let wide = to_wide_with_nul(root.as_os_str());
        let convert = |access| {
            // SAFETY: the path is terminated and no handle is inherited.
            let raw = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    ptr::null_mut(),
                )
            };
            if raw == INVALID_HANDLE_VALUE {
                return false;
            }
            let handle = HandleGuard(raw);
            let mut returned = 0;
            // SAFETY: the initialized reparse buffer and output live through the synchronous call.
            let changed = unsafe {
                windows_sys::Win32::System::IO::DeviceIoControl(
                    handle.as_raw(),
                    0x000900a4,
                    data.as_ptr().cast(),
                    data.len() as u32,
                    ptr::null_mut(),
                    0,
                    &mut returned,
                    ptr::null_mut(),
                )
            };
            changed != 0
        };
        assert!(
            convert(windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES),
            "junction conversion control must succeed"
        );
        let sid = capability_sid(&entry.capability_name).unwrap();
        let _result = walk::children(&root_target, &entry.path, sid.raw(), Some((TOOL_ACCESS, 0)));
        let (file, _) = open_permissions(&secret, false).unwrap();
        assert!(
            !has_grant(&file, &secret, sid.raw(), TOOL_ACCESS, 0).unwrap(),
            "setup followed the changed directory and granted access outside the approved tree"
        );
    }

    #[test]
    fn a_tree_that_was_writable_and_is_now_only_readable_loses_write_access_on_the_next_grant() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tree");
        std::fs::create_dir(&root).unwrap();
        let child = root.join("file.txt");
        std::fs::write(&child, "data").unwrap();
        let entry = grant_for(
            &root,
            Permission::ToolReadExecute,
            &current_user_sid().unwrap(),
        )
        .unwrap();
        let sid = capability_sid(&entry.capability_name).unwrap();
        let rw_mask = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE;
        let ro_mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        let dir_flags = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;

        let (_parents, root_target) = pin_grant(&entry).unwrap();
        update_pinned_ace_with_identity(
            &root_target.handle,
            root_target.identity,
            true,
            &entry.path,
            sid.raw(),
            Some((rw_mask, dir_flags)),
        )
        .unwrap();
        walk::children(
            &root_target,
            &entry.path,
            sid.raw(),
            Some((rw_mask, dir_flags)),
        )
        .unwrap();

        // Created after the RW grant on `root` so NTFS stamps an inherited RW ACE.
        let inherited_child = root.join("inherited.txt");
        std::fs::write(&inherited_child, "inherited-data").unwrap();

        let (child_handle, _) = open_permissions(&child, false).unwrap();
        let (inherited_handle, _) = open_permissions(&inherited_child, false).unwrap();
        let (_, inherited_before_desc) = read_dacl(&inherited_handle, &inherited_child).unwrap();
        let inherited_before_ctrl = DaclInheritance::of(&inherited_before_desc).unwrap();
        assert!(
            has_grant(
                &root_target.handle,
                &entry.path,
                sid.raw(),
                FILE_GENERIC_WRITE,
                dir_flags
            )
            .unwrap()
        );
        assert!(has_grant(&child_handle, &child, sid.raw(), FILE_GENERIC_WRITE, 0).unwrap());
        assert!(
            has_grant(
                &inherited_handle,
                &inherited_child,
                sid.raw(),
                FILE_GENERIC_WRITE,
                0
            )
            .unwrap()
        );

        update_pinned_ace_with_identity(
            &root_target.handle,
            root_target.identity,
            true,
            &entry.path,
            sid.raw(),
            Some((ro_mask, dir_flags)),
        )
        .unwrap();
        walk::children(
            &root_target,
            &entry.path,
            sid.raw(),
            Some((ro_mask, dir_flags)),
        )
        .unwrap();

        assert!(
            has_grant(
                &root_target.handle,
                &entry.path,
                sid.raw(),
                ro_mask,
                dir_flags
            )
            .unwrap()
        );
        assert!(
            !has_grant(
                &root_target.handle,
                &entry.path,
                sid.raw(),
                FILE_GENERIC_WRITE,
                0
            )
            .unwrap(),
            "downgraded directory must not retain write access"
        );
        assert!(has_grant(&child_handle, &child, sid.raw(), ro_mask, 0).unwrap());
        assert!(
            !has_grant(&child_handle, &child, sid.raw(), FILE_GENERIC_WRITE, 0).unwrap(),
            "downgraded child file must not retain write access"
        );
        assert!(has_grant(&inherited_handle, &inherited_child, sid.raw(), ro_mask, 0).unwrap());
        assert!(
            !has_grant(
                &inherited_handle,
                &inherited_child,
                sid.raw(),
                FILE_GENERIC_WRITE,
                0
            )
            .unwrap(),
            "downgraded child with inherited RW ACE must not retain write access"
        );
        let (_, inherited_after_desc) = read_dacl(&inherited_handle, &inherited_child).unwrap();
        assert_eq!(
            DaclInheritance::of(&inherited_after_desc).unwrap(),
            inherited_before_ctrl,
            "narrowing an inherited RW ACE must preserve DACL inheritance control"
        );
    }

    #[test]
    fn no_propagate_inherit_ace_does_not_satisfy_inheritable_directory_grant() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tree");
        std::fs::create_dir(&root).unwrap();
        let entry = grant_for(
            &root,
            Permission::ToolReadExecute,
            &current_user_sid().unwrap(),
        )
        .unwrap();
        let sid = capability_sid(&entry.capability_name).unwrap();
        let (_parents, root_target) = pin_grant(&entry).unwrap();
        let limited_flags = OBJECT_INHERIT_ACE
            | CONTAINER_INHERIT_ACE
            | windows_sys::Win32::Security::NO_PROPAGATE_INHERIT_ACE;
        let full_flags = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;

        update_pinned_ace_with_identity(
            &root_target.handle,
            root_target.identity,
            true,
            &entry.path,
            sid.raw(),
            Some((TOOL_ACCESS, limited_flags)),
        )
        .unwrap();
        assert!(
            !has_grant(
                &root_target.handle,
                &entry.path,
                sid.raw(),
                TOOL_ACCESS,
                full_flags
            )
            .unwrap(),
            "NO_PROPAGATE_INHERIT_ACE must not satisfy an unrestricted inheritable grant"
        );
        assert!(
            !has_exact_grant(
                &root_target.handle,
                &entry.path,
                sid.raw(),
                TOOL_ACCESS,
                full_flags
            )
            .unwrap()
        );

        update_pinned_ace_with_identity(
            &root_target.handle,
            root_target.identity,
            true,
            &entry.path,
            sid.raw(),
            Some((TOOL_ACCESS, full_flags)),
        )
        .unwrap();
        assert!(
            has_exact_grant(
                &root_target.handle,
                &entry.path,
                sid.raw(),
                TOOL_ACCESS,
                full_flags
            )
            .unwrap()
        );
    }
}
