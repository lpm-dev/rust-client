//! AppContainer launcher backend for `lpm-sandbox-helper.exe`.
//!
//! The high-level flow:
//!
//! 1. **SID create-or-reuse.** Call
//!    [`CreateAppContainerProfile`] for the requested profile name
//!    while holding a cross-process creation lock; on
//!    `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)` fall back to
//!    [`DeriveAppContainerSidFromAppContainerName`] for the same
//!    name. Production supplies one stable name for each project and
//!    package and keeps the profile between runs.
//! 2. **DACL policy.** Walk each readable/writable tree, opening every
//!    entry relative to the tree root's handle without passing through
//!    a reparse point. `SET_ACCESS` grants the invocation SID access.
//!    Current secret files get an explicit deny for the invocation SID
//!    for the run, which is the only entry released afterwards. Every
//!    DACL update holds a per-file lock, and other trustees' ACEs are
//!    preserved.
//! 3. **STARTUPINFOEXW + SECURITY_CAPABILITIES.** Build a process
//!    creation attribute list carrying
//!    [`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`] and a handle list
//!    naming the only handles the child inherits: its stdio. Strict
//!    mode ships no network capability (default-deny including
//!    outbound network); Default mode adds the `InternetClient`
//!    capability SID. Both carry the `lpm.filesystem.v1.*`
//!    capabilities of tool directories an administrator approved,
//!    which grant file access only.
//! 4. **Job Object + spawn + wait.** Open the Job the caller made with
//!    `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, or make one, `CreateProcessW` with
//!    `CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT |
//!    CREATE_NEW_PROCESS_GROUP` and the Job in the attribute list, so
//!    the child is in the Job from its creation, `ResumeThread`,
//!    `WaitForSingleObject(INFINITE)`, end what the child left running
//!    in the Job and wait until the Job holds no process, propagate the
//!    child's exit code.
//!
//! ## Cleanup-on-crash story
//!
//! The Job ends its processes when its last handle closes. A helper
//! that made its own Job holds the only handle, so its death, including
//! a crash partway through DACL setup, ends the lifecycle child. Where
//! the helper's caller made the Job and named it with `--job`, the caller
//! holds it too: the child then outlives a stopped helper until the
//! caller ends the Job's processes, which the Job tells it for certain,
//! or goes itself.
//!
//! Nor does it outlive the process that started the helper. Windows
//! ends no child with its parent, so the helper waits on that process
//! beside the child, ends the child's whole Job when it goes first, and
//! then takes back what the run set, as after any other exit.
//!
//! Secret-file DACLs are restored byte-for-byte once no process of the
//! run is left: the helper waits for its Job to empty first. A later run
//! or cleanup of the identity first ends the Jobs the grant record names
//! for runs that were stopped, and then waits until no process is found
//! running as the identity. The identity's cleanup, once its package
//! leaves the project, revokes its trees and deletes its profile.

#![cfg(target_os = "windows")]

use crate::windows_command_line::build_command_line_wide;
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_INVALID_PARAMETER, ERROR_SUCCESS,
    FILETIME, GetHandleInformation, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, HLOCAL,
    INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation, SetLastError, WAIT_ABANDONED,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SET_ACCESS,
    SetEntriesInAclW, TRUSTEE_IS_GROUP, TRUSTEE_IS_SID, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, AddAce, CONTAINER_INHERIT_ACE, CreateWellKnownSid,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, InitializeAcl, OBJECT_INHERIT_ACE,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
    WELL_KNOWN_SID_TYPE, WinBuiltinAnyPackageSid, WinCapabilityInternetClientSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileAttributeTagInfo,
    GetFileInformationByHandleEx, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, OpenJobObjectW, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateMutexW,
    CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetExitCodeProcess, GetProcessTimes, INFINITE, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcess, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_BASIC_INFORMATION, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, ReleaseMutex, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute, WaitForMultipleObjects, WaitForSingleObject,
};

use crate::helper_protocol::{HelperArgs, StdioMode, split_env_entry};

/// Explicit setup for Windows sandbox filesystem permissions.
mod identity;
mod processes;
pub mod setup;

#[cfg(test)]
pub(crate) use identity::record_identity;
pub(crate) use identity::{IDENTITY_RECORD_VERSION, IdentityRecord};

/// `SE_GROUP_ENABLED` from winnt.h. The Attributes field of every
/// `SID_AND_ATTRIBUTES` inside a `SECURITY_CAPABILITIES.Capabilities`
/// array must carry this bit — otherwise the capability SID is
/// present in the token but DISABLED, and AppContainer denies the
/// matching resources as if it weren't listed.
///
/// windows-sys exposes this constant under `Win32_System_SystemServices`,
/// which we don't otherwise need, so the literal is inlined.
const SE_GROUP_ENABLED: u32 = 0x0000_0004;
// WinNT's ACCESS_ALLOWED_ACE_TYPE and ACCESS_DENIED_ACE_TYPE. windows-sys
// exposes them through SystemServices, which would otherwise add an unused
// feature namespace.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
// WinNT's JOB_OBJECT_ASSIGN_PROCESS, JOB_OBJECT_QUERY and
// JOB_OBJECT_TERMINATE, inlined for the same reason: what a run does with
// a Job its caller made. Creating a process in a Job needs the first.
const JOB_ACCESS: u32 = 0x0001 | 0x0004 | 0x0008;
const PROFILE_CREATION_MUTEX_NAME: &str = r"Local\LpmSandboxAppContainerProfileCreation";

// ── Error type ───────────────────────────────────────────────────────

/// Failure shape for the AppContainer launcher. Each variant carries
/// the named API call + the Win32 error code so a failure on a
/// developer host is self-diagnosable without re-running under a
/// debugger.
#[derive(Debug, thiserror::Error)]
pub enum AppContainerError {
    /// A required filesystem permission needs explicit administrator setup.
    #[error(
        "Windows sandbox permissions are missing for {path}. Preview them with `lpm doctor sandbox-setup`. Apply the preview from an administrator terminal for your normal Windows user, then retry without elevation."
    )]
    SetupRequired {
        /// Directory whose metadata is inaccessible to the sandbox.
        path: PathBuf,
    },
    /// Explicit sandbox setup could not complete.
    #[error("Windows sandbox setup failed: {reason}")]
    Setup {
        /// The failed setup operation and recovery information.
        reason: String,
    },
    /// `CreateMutexW` failed opening the cross-process profile creation lock.
    #[error("CreateMutexW(AppContainer profile creation) failed with Win32 error {last_error}")]
    CreateProfileMutex {
        /// `GetLastError` reading.
        last_error: u32,
    },
    /// Waiting for the cross-process profile creation lock failed.
    #[error(
        "WaitForSingleObject(AppContainer profile creation mutex) returned unexpected value 0x{wait_result:08X} with Win32 error {last_error}"
    )]
    WaitProfileMutex {
        /// Raw value returned by `WaitForSingleObject`.
        wait_result: u32,
        /// `GetLastError` reading.
        last_error: u32,
    },
    /// `CreateAppContainerProfile` returned an HRESULT other than
    /// `S_OK` or `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`.
    #[error("CreateAppContainerProfile({name}) failed with HRESULT 0x{hresult:08X}")]
    CreateProfile {
        /// AppContainer name we tried to register.
        name: String,
        /// HRESULT returned by the Win32 call.
        hresult: i32,
    },
    /// `DeriveAppContainerSidFromAppContainerName` failed on the
    /// already-exists fallback path.
    #[error(
        "DeriveAppContainerSidFromAppContainerName({name}) failed with HRESULT 0x{hresult:08X}"
    )]
    DeriveSid {
        /// AppContainer name we tried to derive.
        name: String,
        /// HRESULT returned by the Win32 call.
        hresult: i32,
    },
    /// `CreateWellKnownSid` failed building the `InternetClient`
    /// capability SID.
    #[error("CreateWellKnownSid(InternetClient) failed with Win32 error {last_error}")]
    WellKnownSid {
        /// `GetLastError` reading.
        last_error: u32,
    },
    /// Opening a path for its DACL, or reading the DACL, failed.
    #[error("cannot read permissions for {path}: Win32 error {win32_error}")]
    ReadDacl {
        /// Path whose DACL we tried to read.
        path: PathBuf,
        /// The `WIN32_ERROR` the open or the read failed with.
        win32_error: u32,
    },
    /// `SetEntriesInAclW` failed merging the AppContainer ACE.
    #[error("SetEntriesInAclW({path}) failed with Win32 error {win32_error}")]
    MergeDacl {
        /// Path whose DACL we were updating.
        path: PathBuf,
        /// `WIN32_ERROR` returned by the call.
        win32_error: u32,
    },
    /// `SetNamedSecurityInfoW` failed writing the merged DACL back.
    #[error("cannot update permissions for {path}: Win32 error {win32_error}")]
    WriteDacl {
        /// Path we tried to update.
        path: PathBuf,
        /// `WIN32_ERROR` returned by the call.
        win32_error: u32,
    },
    /// Reading or writing a record of an AppContainer's grants, or of the
    /// trees already swept, failed.
    #[error("failed to read or update the AppContainer grant record {path}: {source}")]
    GrantRecord {
        /// The record.
        path: PathBuf,
        /// Filesystem error returned while writing or removing it.
        #[source]
        source: std::io::Error,
    },
    /// Writing the record of which project and package the identity
    /// belongs to failed before a run set anything.
    #[error("failed to record this package's sandbox identity in {path}: {source}")]
    RecordIdentity {
        /// The record.
        path: PathBuf,
        /// Filesystem error returned while writing it.
        #[source]
        source: std::io::Error,
    },
    /// Removing the record of a released identity failed.
    #[error("failed to remove the record of this package's sandbox identity {path}: {source}")]
    ForgetIdentity {
        /// The record.
        path: PathBuf,
        /// Filesystem error returned while removing it.
        #[source]
        source: std::io::Error,
    },
    /// Inspecting a secret-deny path failed before its DACL could be updated.
    #[error("failed to inspect AppContainer DACL policy path {path}: {source}")]
    InspectDaclPath {
        /// Path whose metadata could not be read.
        path: PathBuf,
        /// Filesystem error returned by `symlink_metadata`.
        #[source]
        source: std::io::Error,
    },
    /// The supplied root path is a reparse point (symlink / junction).
    /// Refuse rather than silently follow.
    #[error(
        "allow-set root {path} is a reparse point (symlink / junction / mount point); refusing to follow it because the DACL grant would apply to the reparse-point target, potentially outside the intended allow-set tree"
    )]
    ReparsePointRoot {
        /// Path that resolved to a reparse point.
        path: PathBuf,
    },
    /// A path a run was to resolve as a link is no longer one.
    #[error("{path} is no longer a link")]
    NotALink {
        /// The path.
        path: PathBuf,
    },
    /// `InitializeProcThreadAttributeList` failed sizing or
    /// initializing the attribute list buffer.
    #[error("InitializeProcThreadAttributeList failed with Win32 error {last_error}")]
    InitAttrList {
        /// `GetLastError` reading.
        last_error: u32,
    },
    /// `UpdateProcThreadAttribute` failed attaching the
    /// `SECURITY_CAPABILITIES` attribute.
    #[error(
        "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed with Win32 error {last_error}"
    )]
    UpdateAttrList {
        /// `GetLastError` reading.
        last_error: u32,
    },
    /// `CreateJobObjectW` returned NULL.
    #[error("CreateJobObjectW failed with Win32 error {last_error}")]
    CreateJob {
        /// `GetLastError` reading.
        last_error: u32,
    },
    /// `OpenJobObjectW` failed for the Job the helper's caller named.
    #[error("OpenJobObjectW({name}) failed with Win32 error {last_error}")]
    OpenJob {
        /// The Job's name.
        name: String,
        /// `GetLastError` reading.
        last_error: u32,
    },
    /// `SetInformationJobObject` failed configuring KILL_ON_JOB_CLOSE.
    #[error("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed with Win32 error {last_error}")]
    ConfigureJob {
        /// `GetLastError` reading.
        last_error: u32,
    },
    /// `CreateProcessW` failed.
    #[error("CreateProcessW({program:?}) failed with Win32 error {last_error}")]
    CreateProcess {
        /// Program path we tried to spawn.
        program: OsString,
        /// `GetLastError` reading.
        last_error: u32,
    },
    /// The shell cannot use the requested directory without changing its meaning.
    #[error("cannot use working directory {path:?}: {source}")]
    WorkingDirectory {
        /// Requested working directory.
        path: PathBuf,
        /// Filesystem error or shell path limitation.
        source: std::io::Error,
    },
    /// `ResumeThread` failed starting the suspended lifecycle child,
    /// which ends with its Job.
    #[error("ResumeThread failed with Win32 error {last_error}")]
    Resume {
        /// `GetLastError` reading.
        last_error: u32,
    },
    /// `CreateFileW(NUL, ...)` failed opening the `Null` stdio
    /// stand-in.
    #[error("CreateFileW(NUL, {role}) failed with Win32 error {last_error}")]
    OpenNul {
        /// Which stdio role (`stdin`, `stdout`, `stderr`).
        role: &'static str,
        /// `GetLastError` reading.
        last_error: u32,
    },
    /// The wait for the lifecycle child, alone or beside the helper's
    /// caller, returned an unexpected value.
    #[error("waiting for the lifecycle child returned unexpected value 0x{wait_result:08X}")]
    Wait {
        /// Raw value returned by `WaitForSingleObject` or
        /// `WaitForMultipleObjects`.
        wait_result: u32,
    },
    /// `TerminateJobObject` failed ending the processes a run's Job
    /// still held.
    #[error("TerminateJobObject failed with Win32 error {last_error}")]
    EndJob {
        /// Win32 error code from `GetLastError()`.
        last_error: u32,
    },
    /// `QueryInformationJobObject` failed counting the processes a run's
    /// Job still held.
    #[error("QueryInformationJobObject failed with Win32 error {last_error}")]
    QueryJob {
        /// Win32 error code from `GetLastError()`.
        last_error: u32,
    },
    /// A run's Job still held processes after the wait for them to end.
    /// The run's read denials stay set for the identity's next run.
    #[error(
        "{active} of the script's processes did not end within {waited_secs} seconds; what the run set stays until the package's next run"
    )]
    JobNotEmpty {
        /// Processes the Job still counted as active.
        active: u32,
        /// How long the helper waited.
        waited_secs: u64,
    },
    /// The running processes couldn't be listed, so none could be shown
    /// to run as the identity.
    #[error("listing the running processes failed with Win32 error {last_error}")]
    ListProcesses {
        /// Win32 error code from `GetLastError()`.
        last_error: u32,
    },
    /// Processes of the identity outlasted the wait for them. Its read
    /// denials stay set, and no run of the identity starts, until they end.
    #[error(
        "an earlier run of this package left processes running ({processes}); end them and retry"
    )]
    IdentityInUse {
        /// Ids of the processes that still run as the identity.
        processes: processes::ProcessIds,
    },
    /// The identity stayed held by a process that didn't take back what
    /// a stopped run of it set, so that stays set and recorded.
    #[error(
        "another process holds this package's sandbox identity and hasn't taken back what \
         the stopped run set"
    )]
    IdentityHeld,
    /// A cleanup found the identity held for longer than it waits.
    #[error(
        "another process holds this package's sandbox identity, as a run of its scripts in \
         this project does until the script ends, so nothing of it was cleaned up"
    )]
    IdentityBusy,
    /// The process that started the run ended before the run held its
    /// identity, so it set nothing and started no script.
    #[error(
        "the process that started this run ended before the run held the package's sandbox \
         identity"
    )]
    CallerEnded,
    /// `GetExitCodeProcess` failed extracting the lifecycle child's
    /// exit code after it terminated.
    #[error("GetExitCodeProcess failed with Win32 error {last_error}")]
    ExitCode {
        /// `GetLastError` reading.
        last_error: u32,
    },
    /// The secret path had a null DACL, which cannot be narrowed without
    /// reconstructing the host user's access policy.
    #[error(
        "secret path {path} has a null DACL; refusing to run with an unverifiable secret policy"
    )]
    NullDacl {
        /// Path whose null DACL was observed.
        path: PathBuf,
    },
    /// A Win32 ACL primitive failed while removing this invocation's SID.
    #[error(
        "failed to filter the AppContainer SID from the DACL on {path}: Win32 error {win32_error}"
    )]
    FilterDacl {
        /// Path whose DACL could not be filtered.
        path: PathBuf,
        /// `GetLastError` reading from the failed ACL primitive.
        win32_error: u32,
    },
    /// Restoring a secret path's original DACL failed.
    #[error("failed to restore the original DACL on {path}: Win32 error {win32_error}")]
    RestoreDacl {
        /// Path whose original DACL could not be restored.
        path: PathBuf,
        /// `GetLastError` reading.
        win32_error: u32,
    },
    /// Deleting an ephemeral AppContainer profile failed.
    #[error("DeleteAppContainerProfile({name}) failed with HRESULT 0x{hresult:08X}")]
    DeleteProfile {
        /// AppContainer profile name.
        name: String,
        /// HRESULT returned by the Win32 call.
        hresult: i32,
    },
}

// ── RAII guards ──────────────────────────────────────────────────────

/// Wraps a `LocalAlloc`-managed PSID. AppContainer SIDs returned by
/// `CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName`
/// must be freed with `LocalFree`.
struct SidGuard(PSID);

impl Drop for SidGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: documented free-path for SIDs returned by
            // the AppContainer profile / derive APIs.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

/// Wraps any handle whose lifetime ends with `CloseHandle`. Used for
/// the Job Object, the child's process handle, the child's primary
/// thread handle, and any NUL stdio handles we opened.
struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` was produced by a Win32 call that
            // returned a handle this guard owns. Idempotent for the
            // sentinel values we check above.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

impl HandleGuard {
    fn as_raw(&self) -> HANDLE {
        self.0
    }
}

struct ProfileCreationLock(HandleGuard);

impl Drop for ProfileCreationLock {
    fn drop(&mut self) {
        // SAFETY: acquiring the mutex succeeded on this thread and
        // the handle remains open through `self.0`.
        let released = unsafe { ReleaseMutex(self.0.as_raw()) };
        debug_assert_ne!(released, 0, "profile creation mutex must be owned");
    }
}

/// Wraps any `LocalAlloc`-managed pointer (ACLs, security
/// descriptors). `LocalFree` is the documented free-path.
struct LocalAllocGuard(*mut std::ffi::c_void);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was produced by `SetEntriesInAclW` or
            // `GetNamedSecurityInfoW`'s out parameters; both are
            // `LocalAlloc`'d and require `LocalFree`.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

struct AppContainerProfileCleanup {
    name: String,
    wide_name: Vec<u16>,
    active: bool,
}

impl AppContainerProfileCleanup {
    fn new(name: &str, active: bool) -> Self {
        Self {
            name: name.to_owned(),
            wide_name: str_to_wide_with_nul(name),
            active,
        }
    }

    fn delete(&mut self) -> Result<(), AppContainerError> {
        if !self.active {
            return Ok(());
        }
        // SAFETY: `wide_name` is null-terminated and remains alive for the call.
        let hresult = unsafe { DeleteAppContainerProfile(self.wide_name.as_ptr()) };
        if hresult != 0 {
            return Err(AppContainerError::DeleteProfile {
                name: self.name.clone(),
                hresult,
            });
        }
        self.active = false;
        Ok(())
    }
}

impl Drop for AppContainerProfileCleanup {
    fn drop(&mut self) {
        if let Err(error) = self.delete() {
            tracing::error!(target: "lpm_sandbox::helper_appcontainer", "{error}");
        }
    }
}

/// A read denial on one project secret for this run's AppContainer SID,
/// released when the run ends, by [`SecretDenial::remove`]. Dropping it
/// releases it too, until [`SecretDenial::leave_set`] says a script may
/// be running.
struct SecretDenial {
    path: PathBuf,
    /// Owned by the caller's `SidGuard`, which outlives every denial.
    sid: PSID,
    set: bool,
    removed_on_drop: bool,
}

/// Fails for a listed secret that exists and this user can't change,
/// before anything is recorded or set. The run couldn't deny it, and a
/// cleanup that can't read it couldn't tell that it holds nothing of the
/// run.
fn refuse_secrets_that_cannot_be_denied(listed: &[PathBuf]) -> Result<(), AppContainerError> {
    for path in listed {
        match std::fs::symlink_metadata(path) {
            Ok(_) => setup::require_changeable(path)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(AppContainerError::InspectDaclPath {
                    path: path.clone(),
                    source,
                });
            }
        }
    }
    Ok(())
}

impl SecretDenial {
    /// Denies `sid` reading `path`. A secret removed since it was listed
    /// needs no denial.
    fn apply(path: &Path, sid: PSID) -> Result<Option<Self>, AppContainerError> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(AppContainerError::InspectDaclPath {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
        setup::deny_appcontainer_read(path, sid)?;
        Ok(Some(Self {
            path: path.to_path_buf(),
            sid,
            set: true,
            removed_on_drop: true,
        }))
    }

    fn remove(&mut self) -> Result<(), AppContainerError> {
        if self.set {
            setup::remove_appcontainer_read_deny(&self.path, self.sid)?;
            self.set = false;
        }
        Ok(())
    }

    /// Keeps the denial unless [`SecretDenial::remove`] is called: a
    /// return or a panic that drops it no longer takes it off. Where the
    /// run has a grant record, the record still names the denial, and the
    /// identity's next run or its cleanup takes it back. A run without
    /// one leaves it for good.
    fn leave_set(&mut self) {
        self.removed_on_drop = false;
    }
}

impl Drop for SecretDenial {
    fn drop(&mut self) {
        if !self.removed_on_drop {
            return;
        }
        if let Err(error) = self.remove() {
            tracing::error!(target: "lpm_sandbox::helper_appcontainer", "{error}");
        }
    }
}

/// Wraps an `InitializeProcThreadAttributeList`-allocated attribute
/// list. The destructor calls `DeleteProcThreadAttributeList` first
/// (frees internal references), then the Box drop reclaims the
/// underlying byte buffer.
struct AttrListGuard {
    /// Owns the byte buffer that backs the attribute list.
    _buf: Box<[u8]>,
    /// Pointer into the buffer that `InitializeProcThreadAttributeList`
    /// initialized. Borrowed by `STARTUPINFOEXW.lpAttributeList`.
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
    /// The handle list's array, which the list points into.
    inherited: Box<[HANDLE]>,
    /// The Job list's array, which the list points into as well.
    jobs: Box<[HANDLE]>,
}

impl AttrListGuard {
    fn list(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.list
    }

    fn inherits_handles(&self) -> bool {
        !self.inherited.is_empty()
    }
}

impl Drop for AttrListGuard {
    fn drop(&mut self) {
        if !self.list.is_null() {
            // SAFETY: `self.list` was produced by
            // `InitializeProcThreadAttributeList` on the buffer we
            // still own. `DeleteProcThreadAttributeList` is the
            // documented teardown; the buffer itself is freed by
            // the Box drop after this.
            unsafe {
                DeleteProcThreadAttributeList(self.list);
            }
        }
    }
}

// ── Entry point ──────────────────────────────────────────────────────

/// Run the helper's AppContainer spawn dance against `args`.
///
/// Returns the lifecycle child's exit code on success. Setup
/// failures (DACL grant, SID derive, profile create) and spawn
/// failures all surface as [`AppContainerError`] with a named
/// variant so stderr is self-diagnosable.
pub fn run_appcontainer_spawn(args: HelperArgs) -> Result<i32, AppContainerError> {
    // Looked up before anything else: the id that names the caller can
    // name another process soon after the caller ends.
    let caller = Caller::of_this_process();
    // 1. Derive (or create) the AppContainer SID. The run holds the
    //    identity until its script's last process is gone, so no other
    //    run of it changes its entries meanwhile. One without a grant
    //    record sets and removes them just the same.
    let _identity = identity::lock(&args.appcontainer_name, &caller)?;
    // Recorded before the profile exists or holds anything, under the
    // lock a release of the identity takes to remove the record, so the
    // record outlasts whatever this run sets.
    if let (Some(record), Some(owner)) = (&args.identity_record, &args.identity_owner) {
        identity::record_identity(record, owner)?;
    }
    let sid = create_or_reuse_appcontainer_sid(&args.appcontainer_name)?;
    let mut profile_cleanup =
        AppContainerProfileCleanup::new(&args.appcontainer_name, args.delete_appcontainer_profile);
    // What a run of this identity that was stopped before it ended left
    // set comes off first, once none of the identity's processes is left,
    // then the trees the identity was granted before and no longer is.
    // Revoking one of those takes every entry of the identity off it and
    // what is inside it, so it comes before this run sets its own entries
    // there.
    let granted: Vec<PathBuf> = args
        .best_effort_readable_dirs
        .iter()
        .chain(&args.readable_dirs)
        .chain(&args.writable_dirs)
        .cloned()
        .collect();
    if let Some(record) = &args.grant_record {
        identity::take_back_run_access(record, sid.0)?;
        identity::revoke_stale_grants(record, &granted, sid.0)?;
    }
    // What this run sets until it ends is recorded before any of it is
    // set, and nothing is set that the record doesn't name. A listed
    // secret that doesn't exist yet is named too: one that appears while
    // the trees are granted is still denied.
    refuse_secrets_that_cannot_be_denied(&args.secret_read_denied_paths)?;
    let mut prepared_access = setup::prepare(&args, &sid, |traversed, links| {
        let Some(record) = &args.grant_record else {
            return Ok(());
        };
        identity::record_run_access(
            record,
            &identity::RunAccess {
                traversed: traversed.to_vec(),
                links: links.to_vec(),
                denied: args.secret_read_denied_paths.clone(),
                // A Job the caller holds keeps the script running after
                // this helper is stopped, so whoever takes this run's
                // entries back must end it first.
                jobs: args.job.iter().cloned().collect(),
            },
        )
    })?;

    // Once, grants that profiles of earlier releases, one per run, left on
    // this run's trees.
    if let Some(record) = &args.sweep_record {
        let owned: Vec<PathBuf> = args
            .readable_dirs
            .iter()
            .chain(&args.writable_dirs)
            .cloned()
            .collect();
        identity::sweep_dead_grants(record, &owned, sid.0)?;
    }

    // 2. Apply this invocation's allow-set. Secret denials land last and
    //    are released after exit.
    //
    // Spec-derived allow-set entries (readable_dirs + writable_dirs)
    // use STRICT semantics: a root-level grant failure is fatal
    // because those paths come from the install pipeline's own
    // configuration (package_dir, project_dir, ~/.cache,
    // tmpdir, sandboxWriteDirs entries) and a failure means the
    // sandbox can't be constructed correctly — surface the error
    // rather than silently dropping containment.
    //
    // PATH-derived tool dirs (best_effort_readable_dirs) use the
    // BEST-EFFORT path: a root-level failure is noted but the
    // spawn proceeds. This handles the SYSTEM-owned-tool-dir case
    // (e.g. `C:\Program Files\nodejs` is owned by SYSTEM and
    // unprivileged `lpm.exe` can't modify its DACL). The lifecycle
    // child either succeeds (script doesn't need that tool, or the
    // tool happens to be in a user-writable location) or fails with
    // its own "tool not found" error, and the noted directories are
    // reported after it.
    let mut unreadable_tools = Vec::new();
    for dir in &args.best_effort_readable_dirs {
        if dir
            .canonicalize()
            .is_ok_and(|path| prepared_access.configured_tools.contains(&path))
        {
            continue;
        }
        if let Some(reason) = grant_dacl_ace_to_tree(
            dir,
            outermost_writable_ancestor(dir, &args.writable_dirs),
            sid.0,
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            /* strict_root */ false,
        )? {
            unreadable_tools.push((dir.clone(), reason));
        }
    }
    for dir in &args.readable_dirs {
        grant_dacl_ace_to_tree(
            dir,
            outermost_writable_ancestor(dir, &args.writable_dirs),
            sid.0,
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            /* strict_root */ true,
        )?;
    }
    for dir in &args.writable_dirs {
        grant_dacl_ace_to_tree(
            dir,
            outermost_writable_ancestor(dir, &args.writable_dirs),
            sid.0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE,
            /* strict_root */ true,
        )?;
    }
    if let Some(record) = &args.grant_record {
        identity::record_grants(record, &granted)?;
    }
    let mut secret_denials = Vec::with_capacity(args.secret_read_denied_paths.len());
    for path in &args.secret_read_denied_paths {
        secret_denials.extend(SecretDenial::apply(path, sid.0)?);
    }

    // 3. Build SECURITY_CAPABILITIES — approved tool capabilities, plus
    //    the InternetClient SID for Default.
    let mut internet_sid_buf = vec![0u8; 64];
    let internet_attrs = if args.grant_internet_client {
        Some(build_capability_attr(
            WinCapabilityInternetClientSid,
            &mut internet_sid_buf,
        )?)
    } else {
        None
    };
    let mut sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        Capabilities: ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let mut caps_storage = Vec::with_capacity(prepared_access.capabilities.len() + 1);
    caps_storage.extend(
        prepared_access
            .capabilities
            .iter()
            .map(|sid| SID_AND_ATTRIBUTES {
                Sid: sid.raw(),
                Attributes: SE_GROUP_ENABLED,
            }),
    );
    caps_storage.extend(internet_attrs);
    if !caps_storage.is_empty() {
        sec_caps.Capabilities = caps_storage.as_mut_ptr();
        sec_caps.CapabilityCount = caps_storage.len() as u32;
    }

    // 4. Build stdio handles. Inherit/Piped → forward our own
    //    GetStdHandle. Null → open NUL with inheritable flag.
    let stdio = open_stdio_handles(&args)?;

    // 5. The Job the script is created in. A script that joined it only
    //    after it was created would, were this helper stopped in between,
    //    stay suspended in no Job for good.
    let job = match &args.job {
        Some(name) => ScriptJob::open(name)?,
        None => ScriptJob::create(None)?,
    };

    // 6. Allocate the attribute list: SECURITY_CAPABILITIES and the
    //    stdio handles as the only ones the child inherits.
    let attr_list = init_attribute_list(&mut sec_caps, stdio.inherited_handles(), &job)?;

    // 7. Render the command line + environment + working dir. We
    //    deliberately do NOT pass `lpApplicationName` (kept NULL)
    //    so Windows parses argv[0] from `lpCommandLine` AND
    //    searches PATH — the install pipeline frequently passes
    //    bare program names (`cmd.exe`, `node`, `npm`) that resolve
    //    via System32 / nvm dirs / etc. With
    //    `lpApplicationName` set, `CreateProcessW` treats it as a
    //    literal path and a bare name fails with ERROR_FILE_NOT_FOUND.
    //    Quoting the executable ensures the first token
    //    is unambiguously the program path even when it contains
    //    spaces.
    let mut cmdline_wide = build_command_line_wide(&args.program, &args.program_args);
    let env_wide = build_environment_block(&args.envs, args.env_clear);
    let working_dir_wide = args
        .working_dir
        .as_ref()
        .map(|path| process_working_directory(path, &args.program))
        .transpose()?
        .map(|path| to_wide_with_nul(path.as_os_str()));

    // 8. Build STARTUPINFOEXW with the attribute list + stdio handles.
    //    The base StartupInfo is the inner field; the EX wrapper
    //    carries the attribute list pointer.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = stdio.stdin;
    startup.StartupInfo.hStdOutput = stdio.stdout;
    startup.StartupInfo.hStdError = stdio.stderr;
    startup.lpAttributeList = attr_list.list();

    // A script may run from here on, so a denial comes off only once the
    // Job is seen empty below, and no longer when it is dropped.
    secret_denials.iter_mut().for_each(SecretDenial::leave_set);
    let outcome = run_script(
        &job,
        &caller,
        &args.program,
        &mut cmdline_wide,
        &env_wide,
        working_dir_wide.as_deref(),
        &startup,
        attr_list.inherits_handles(),
    );
    // The identity keeps its trees between runs, so a secret inside one
    // is readable for it again once its denial comes off. Nothing of the
    // run comes off while one of its processes is left.
    if let Err(not_ended) = job.end_every_process(JOB_END_WAIT) {
        // The error that says the denials stay is the one reported.
        if let Err(error) = outcome {
            tracing::error!(target: "lpm_sandbox::helper_appcontainer", "{error}");
        }
        return Err(not_ended);
    }
    if matches!(outcome, Ok(exit_code) if exit_code != 0) {
        // A reader gone from the other end of stderr mustn't change the
        // exit code the script's caller sees.
        let _ = std::io::Write::write_all(
            &mut std::io::stderr(),
            unreadable_tools_report(&unreadable_tools).as_bytes(),
        );
    }
    // A script that couldn't be started leaves the run's entries no more
    // than one that ran.
    for denial in secret_denials.iter_mut().rev() {
        denial.remove()?;
    }
    let (traversed, links) = prepared_access.release();
    let taken_back = identity::RunAccess {
        traversed,
        links,
        denied: args.secret_read_denied_paths.clone(),
        jobs: args.job.iter().cloned().collect(),
    };
    if let Some(record) = &args.grant_record
        && let Err(error) = identity::forget_run_access(record, &taken_back)
    {
        // The record then names access this run no longer holds, which the
        // next run finds already taken back.
        tracing::warn!(target: "lpm_sandbox::helper_appcontainer", "{error}");
    }
    let exit_code = outcome?;
    profile_cleanup.delete()?;
    // Exit codes >= 0x80000000 are Windows STATUS_* values
    // (signaling crashes, access violations, etc.); cast through
    // the u32→i32 reinterpretation so the helper's caller can
    // observe the same numeric value the lifecycle child saw.
    Ok(exit_code as i32)
}

/// Starts the script in `job` and waits until it exits or the helper's
/// caller ends, which ends the script. Returns the script's exit code.
#[allow(clippy::too_many_arguments)]
fn run_script(
    job: &ScriptJob,
    caller: &Caller,
    program: &OsStr,
    command_line: &mut [u16],
    environment: &[u16],
    working_dir: Option<&[u16]>,
    startup: &STARTUPINFOEXW,
    inherits_handles: bool,
) -> Result<u32, AppContainerError> {
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let creation_flags = CREATE_SUSPENDED
        | EXTENDED_STARTUPINFO_PRESENT
        | CREATE_NEW_PROCESS_GROUP
        | CREATE_UNICODE_ENVIRONMENT;
    // SAFETY: every pointer argument is to a null-terminated buffer or a
    // structure the caller keeps alive for the call, and `startup` holds
    // a valid attribute list. `pi` is a freshly-zeroed out param.
    let ok = unsafe {
        CreateProcessW(
            // lpApplicationName = NULL, so Windows parses argv[0] from
            // the command line and walks PATH for it.
            ptr::null(),
            // Win32 may write into the command line.
            command_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            // Limited to the attribute list's handle list.
            i32::from(inherits_handles),
            creation_flags,
            environment.as_ptr() as *const _,
            working_dir.map_or(ptr::null(), <[u16]>::as_ptr),
            &startup.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        let last = unsafe { GetLastError() };
        return Err(AppContainerError::CreateProcess {
            program: program.to_os_string(),
            last_error: last,
        });
    }
    // Take ownership of the returned handles immediately so any
    // early-return path closes them.
    let child_proc = HandleGuard(pi.hProcess);
    let child_thread = HandleGuard(pi.hThread);

    // A caller that ended while the trees were being granted gets no
    // script started for it: the child stays suspended until its Job ends.
    let outlived_its_caller = if caller.has_ended() {
        true
    } else {
        // SAFETY: child_thread holds a valid suspended-thread handle.
        let prev = unsafe { ResumeThread(child_thread.as_raw()) };
        if prev == u32::MAX {
            let last = unsafe { GetLastError() };
            return Err(AppContainerError::Resume { last_error: last });
        }
        caller.ends_before(child_proc.as_raw())?
    };
    if outlived_its_caller {
        // Nobody may be left to read this, and no reader mustn't stop the
        // cleanup that follows.
        let _ = std::io::Write::write_all(
            &mut std::io::stderr(),
            b"lpm-sandbox-helper: the process that started this run has ended, so its script is stopped\n",
        );
        job.tell_every_process_to_end()?;
        let wait_ms = u32::try_from(JOB_END_WAIT.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: child_proc handle is open for the wait.
        let wait_result = unsafe { WaitForSingleObject(child_proc.as_raw(), wait_ms) };
        if wait_result != WAIT_OBJECT_0 {
            return Err(AppContainerError::Wait { wait_result });
        }
    }

    // SAFETY: child_proc handle is still open, and the child has exited,
    // so its exit code is final.
    let mut exit_code: u32 = 0;
    let ok = unsafe { GetExitCodeProcess(child_proc.as_raw(), &mut exit_code) };
    if ok == 0 {
        let last = unsafe { GetLastError() };
        return Err(AppContainerError::ExitCode { last_error: last });
    }
    Ok(exit_code)
}

// ── The helper's caller ──────────────────────────────────────────────

/// The process that started the helper, as the helper found it.
enum Caller {
    /// Running, and signalled once it ends.
    Running(HandleGuard),
    /// Ended before the helper looked.
    Ended,
    /// Not to be told, so the script runs as if its caller stays.
    Unknown,
}

impl Caller {
    fn of_this_process() -> Self {
        let Some(id) = parent_process_id() else {
            return Self::Unknown;
        };
        // SAFETY: OpenProcess takes no pointers.
        let handle = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                id,
            )
        };
        if handle.is_null() {
            // An id no process has is refused as an invalid parameter.
            return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
                Self::Ended
            } else {
                Self::Unknown
            };
        }
        let handle = HandleGuard(handle);
        // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing.
        let helper = unsafe { GetCurrentProcess() };
        match (creation_time(handle.as_raw()), creation_time(helper)) {
            // A caller is older than what it starts. One that reads as
            // younger is another process that got the id, or the caller
            // itself after the clock was set back, and the two can't be
            // told apart, so neither is waited on.
            (Some(found), Some(helper)) if found <= helper => Self::Running(handle),
            _ => Self::Unknown,
        }
    }

    fn has_ended(&self) -> bool {
        match self {
            // SAFETY: the handle is open, and a zero timeout only reads its state.
            Self::Running(caller) => unsafe {
                WaitForSingleObject(caller.as_raw(), 0) == WAIT_OBJECT_0
            },
            Self::Ended => true,
            Self::Unknown => false,
        }
    }

    /// Waits for `child` to exit or for the caller to end, and says
    /// whether the caller went first. A child that has exited counts as
    /// first, so its exit code is reported whatever became of the caller.
    fn ends_before(&self, child: HANDLE) -> Result<bool, AppContainerError> {
        let wait_result = match self {
            Self::Running(caller) => {
                let handles = [child, caller.as_raw()];
                // SAFETY: both handles are open and the array outlives the call.
                unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) }
            }
            // SAFETY: the child handle is open for the wait.
            Self::Ended | Self::Unknown => unsafe { WaitForSingleObject(child, INFINITE) },
        };
        match wait_result {
            WAIT_OBJECT_0 => Ok(false),
            result if result == WAIT_OBJECT_0 + 1 => Ok(true),
            wait_result => Err(AppContainerError::Wait { wait_result }),
        }
    }
}

fn parent_process_id() -> Option<u32> {
    // SAFETY: the all-zero value is a valid initial state for this plain struct.
    let mut information: PROCESS_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the buffer is a writable struct of the size given, and the
    // returned length isn't asked for.
    let status = unsafe {
        NtQueryInformationProcess(
            GetCurrentProcess(),
            ProcessBasicInformation,
            (&raw mut information).cast(),
            std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            ptr::null_mut(),
        )
    };
    if status != 0 {
        return None;
    }
    u32::try_from(information.InheritedFromUniqueProcessId).ok()
}

/// When the process was created, in the 100 ns intervals Windows counts.
fn creation_time(process: HANDLE) -> Option<u64> {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: the four outputs are writable and live for the call.
    let ok = unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) };
    (ok != 0).then(|| u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
}

// ── SID create-or-reuse ──────────────────────────────────────────────

/// Round-trip a stable AppContainer name into a usable SID, creating
/// the profile on first call and reusing the existing one on
/// subsequent calls.
///
/// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS) = 0x800700B7` is the
/// expected steady-state return: a package's profile, at
/// `%USERPROFILE%\AppData\Local\Packages\<name>\`, lasts across runs and
/// reboots until the package leaves its project and a cleanup run deletes
/// it.
fn create_or_reuse_appcontainer_sid(name: &str) -> Result<SidGuard, AppContainerError> {
    let _creation_lock = acquire_profile_creation_lock()?;
    let wide_name = str_to_wide_with_nul(name);
    // Display name + description show up in the per-user
    // AppContainer profile registry; keep them descriptive so an
    // admin auditing AppContainer profiles can identify lpm.
    let wide_display = str_to_wide_with_nul("LPM Sandbox Lifecycle Child");
    let wide_desc =
        str_to_wide_with_nul("Sandbox container for npm-package lifecycle scripts spawned by lpm");

    let mut sid: PSID = ptr::null_mut();
    // SAFETY: All pointers reference Vec<u16>s owned in this frame.
    // The output `sid` is `LocalAlloc`'d and dropped by SidGuard.
    let hr = unsafe {
        CreateAppContainerProfile(
            wide_name.as_ptr(),
            wide_display.as_ptr(),
            wide_desc.as_ptr(),
            ptr::null(),
            0,
            &mut sid,
        )
    };
    // S_OK on first create.
    if hr == 0 {
        return Ok(SidGuard(sid));
    }
    // 0x800700B7 = HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS).
    let already_exists_hr = 0x8007_0000u32 as i32 | (ERROR_ALREADY_EXISTS as i32 & 0xFFFF);
    if hr == already_exists_hr {
        // Profile registered in a prior run. Derive the SID for the
        // same name to keep DACL grants idempotent across runs.
        return derive_appcontainer_sid(name);
    }
    Err(AppContainerError::CreateProfile {
        name: name.to_owned(),
        hresult: hr,
    })
}

/// The SID the AppContainer profile `name` has, or would have: a digest
/// of the name, whether or not the profile exists.
fn derive_appcontainer_sid(name: &str) -> Result<SidGuard, AppContainerError> {
    let wide_name = str_to_wide_with_nul(name);
    let mut sid: PSID = ptr::null_mut();
    // SAFETY: wide_name lives in this frame and `sid` is a writable out pointer.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(wide_name.as_ptr(), &mut sid) };
    if hr == 0 {
        return Ok(SidGuard(sid));
    }
    Err(AppContainerError::DeriveSid {
        name: name.to_owned(),
        hresult: hr,
    })
}

/// How long a take-back or a cleanup waits for whoever holds the identity
/// to let go of it or, for a take-back, to take the stopped run back.
const HELD_IDENTITY_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Revokes every tree the grant record names from the identity, removes
/// the record and, when asked, deletes the profile: the cleanup an
/// identity gets once its package leaves the project. The identity record
/// goes last, while the identity is still held, so a run waiting for the
/// identity records it again for what it then sets.
pub fn run_revoke_only(args: &HelperArgs) -> Result<i32, AppContainerError> {
    let Some(record) = args.grant_record.as_deref() else {
        return Err(AppContainerError::GrantRecord {
            path: PathBuf::new(),
            source: std::io::Error::other("--revoke-only needs --grant-record"),
        });
    };
    // The process that asked for the cleanup reads what this one says only
    // once it has ended, so a wait without limit would be a silent one.
    let wait_ms = u32::try_from(HELD_IDENTITY_WAIT.as_millis()).unwrap_or(u32::MAX - 1);
    let Some(_identity) = identity::lock_within(&args.appcontainer_name, wait_ms)? else {
        return Err(AppContainerError::IdentityBusy);
    };
    let sid = derive_appcontainer_sid(&args.appcontainer_name)?;
    identity::revoke_all(record, sid.0)?;
    if args.delete_appcontainer_profile {
        let wide_name = str_to_wide_with_nul(&args.appcontainer_name);
        // SAFETY: `wide_name` is null-terminated and lives through the call.
        let hresult = unsafe { DeleteAppContainerProfile(wide_name.as_ptr()) };
        // HRESULT_FROM_WIN32 of ERROR_FILE_NOT_FOUND and ERROR_NOT_FOUND: no
        // profile is left to delete.
        let gone = [0x8007_0002_u32 as i32, 0x8007_0490_u32 as i32];
        if hresult != 0 && !gone.contains(&hresult) {
            return Err(AppContainerError::DeleteProfile {
                name: args.appcontainer_name.clone(),
                hresult,
            });
        }
    }
    if let Some(record) = &args.identity_record {
        identity::forget_identity(record)?;
    }
    Ok(0)
}

/// Takes back what a run of the identity that was stopped left set for as
/// long as it lasted, as the identity's next run does before its own. The
/// process that ended the run asks for it, so a time limit leaves no more
/// behind than a script that exits.
///
/// While another process holds the identity, nothing is taken back here.
/// A run or a cleanup of the identity that holds it takes back what an
/// earlier run left before anything else, and the record then no longer
/// names that run, which `--job` tells from the holder's own. A run still
/// waiting for the identity when it was stopped had set and recorded
/// nothing. Any other holder, which a process of any account can be,
/// leaves the record as it is, and the take-back fails rather than report
/// what didn't happen.
pub fn run_take_back_run(args: &HelperArgs) -> Result<i32, AppContainerError> {
    let Some(record) = args.grant_record.as_deref() else {
        return Err(AppContainerError::GrantRecord {
            path: PathBuf::new(),
            source: std::io::Error::other("--take-back-run needs --grant-record"),
        });
    };
    let sid = derive_appcontainer_sid(&args.appcontainer_name)?;
    let started = std::time::Instant::now();
    loop {
        if let Some(_identity) = identity::lock_within(&args.appcontainer_name, 100)? {
            identity::take_back_stopped_run(record, sid.0)?;
            return Ok(0);
        }
        let still_named = match identity::names_a_stopped_run(record, args.job.as_deref()) {
            Ok(false) => return Ok(0),
            Ok(true) => AppContainerError::IdentityHeld,
            // The holder may be replacing the record at this moment.
            Err(unreadable) => unreadable,
        };
        if started.elapsed() >= HELD_IDENTITY_WAIT {
            return Err(still_named);
        }
    }
}

/// Whether the grant record `record` still names the run whose script is
/// in the Job `job`, which a helper that ended as it should never leaves.
/// A record that can't be read is an error: no run or cleanup of the
/// identity gets past it either.
pub(crate) fn record_names_the_run_in(record: &Path, job: &str) -> Result<bool, AppContainerError> {
    identity::names_a_stopped_run(record, Some(job))
}

fn acquire_profile_creation_lock() -> Result<ProfileCreationLock, AppContainerError> {
    let wide_name = str_to_wide_with_nul(PROFILE_CREATION_MUTEX_NAME);
    // SAFETY: the name is null-terminated and lives through the call.
    let handle = unsafe { CreateMutexW(ptr::null(), 0, wide_name.as_ptr()) };
    if handle.is_null() {
        return Err(AppContainerError::CreateProfileMutex {
            last_error: unsafe { GetLastError() },
        });
    }

    let handle = HandleGuard(handle);
    // SAFETY: `handle` owns a valid mutex handle. An abandoned mutex
    // grants ownership to this thread, so both success values may proceed.
    let wait_result = unsafe { WaitForSingleObject(handle.as_raw(), INFINITE) };
    if wait_result == WAIT_OBJECT_0 || wait_result == WAIT_ABANDONED {
        Ok(ProfileCreationLock(handle))
    } else {
        Err(AppContainerError::WaitProfileMutex {
            wait_result,
            last_error: unsafe { GetLastError() },
        })
    }
}

/// Resolve a well-known capability SID into a `SID_AND_ATTRIBUTES`
/// suitable for the `SECURITY_CAPABILITIES.Capabilities` array.
///
/// Uses the caller-supplied `sid_buf` so the SID's memory lives in
/// the same stack frame as the `SECURITY_CAPABILITIES` struct — no
/// allocation churn, and the buffer's lifetime is the spawn call.
fn build_capability_attr(
    well_known: WELL_KNOWN_SID_TYPE,
    sid_buf: &mut [u8],
) -> Result<SID_AND_ATTRIBUTES, AppContainerError> {
    let mut size = sid_buf.len() as u32;
    // SAFETY: sid_buf is mut-borrowed and big enough; the API
    // writes at most `*size` bytes and updates `*size` with the
    // actual length.
    let ok = unsafe {
        CreateWellKnownSid(
            well_known,
            ptr::null_mut(),
            sid_buf.as_mut_ptr() as PSID,
            &mut size,
        )
    };
    if ok == 0 {
        let last = unsafe { GetLastError() };
        return Err(AppContainerError::WellKnownSid { last_error: last });
    }
    Ok(SID_AND_ATTRIBUTES {
        Sid: sid_buf.as_mut_ptr() as PSID,
        // SE_GROUP_ENABLED is mandatory in capability SID
        // attributes: an attribute of 0 leaves the capability
        // disabled and AppContainer denies the matching resources
        // as if it weren't listed. The plan's positive-control
        // smoke test (Default mode + outbound TCP) fails closed
        // without this bit.
        Attributes: SE_GROUP_ENABLED,
    })
}

// ── DACL grant + walker ──────────────────────────────────────────────

/// Apply an inheritable DACL ACE granting `sid` the given access
/// mask to `root` and every existing descendant.
///
/// **Reparse-point handling.** A reparse-point root
/// (junction / symlink / mount point) is refused, and so is a root
/// reached through a reparse point below `beneath`, the outermost
/// writable root above it ([`outermost_writable_ancestor`]): an earlier
/// script could have turned any directory there into a junction.
/// Descendants are granted through [`setup::GrantTree`], which opens
/// each one relative to the root's handle by a lookup that fails on a
/// reparse point in any component. Lifecycle scripts running at the same
/// time can write inside these trees, so a directory listed during the
/// walk may be a junction by the time its entries are granted.
///
/// `SET_ACCESS` replaces prior explicit entries for this SID while
/// preserving every other trustee's ACL entries.
///
/// A link inside the tree gets [`setup::LINK_ACCESS`] on the link itself,
/// so a script can stat it and read where it leads, and nothing on what it
/// leads to.
///
/// A best-effort root it can't grant isn't an error: why comes back for
/// the caller to report if the script fails. A link, or a path through
/// one, is skipped silently.
fn grant_dacl_ace_to_tree(
    root: &Path,
    beneath: Option<&Path>,
    sid: PSID,
    access_mask: u32,
    strict_root: bool,
) -> Result<Option<String>, AppContainerError> {
    // The root must exist + must not be a reparse point. Missing
    // paths are silently skipped, and so is a strict root that can't
    // be inspected; a best-effort one is reported.
    let meta = match std::fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(error) if strict_root || error.kind() == std::io::ErrorKind::NotFound => {
            tracing::debug!(
                target: "lpm_sandbox::helper_appcontainer",
                "skip DACL grant on {}: {error}",
                root.display(),
            );
            return Ok(None);
        }
        Err(error) => return Ok(Some(format!("this user can't open it: {error}"))),
    };
    if is_link(&meta) {
        if strict_root {
            // Spec-derived entries are under the install pipeline's
            // control — a reparse-point root means the
            // `sandboxWriteDirs` / spec config points at a junction
            // or symlink, which this path refuses to follow
            // (would apply the grant to the link's TARGET,
            // potentially outside the allow-set). Surface to the
            // user so they can fix their config.
            return Err(AppContainerError::ReparsePointRoot {
                path: root.to_path_buf(),
            });
        }
        // Best-effort (PATH-derived tool dirs): Windows ships a lot
        // of PATH entries as junctions/symlinks (per-user OneDrive
        // links, virtual-store redirections, `winget` shims, nvm's
        // `C:\Program Files\nodejs`). Per the same "warn-and-continue"
        // contract that covers SYSTEM-owned DACL failures, a
        // reparse-point root on a best-effort entry is skipped and the
        // spawn proceeds — the pre-fix behavior of hard-aborting on
        // the first PATH-entry junction defeats the entire best-effort
        // lane. It isn't reported either: whether a program is
        // reachable through a link depends on the link's own
        // permissions and its target's, which another PATH entry may
        // grant, as nvm's own directory does.
        return Ok(None);
    }

    if !strict_root && has_inheritable_appcontainer_access(root, access_mask) {
        return Ok(None);
    }

    // Root-grant failure handling depends on `strict_root`:
    //
    // - **Strict (spec-derived allow-set entries):** any failure
    //   here is fatal. These paths are under the install
    //   pipeline's control (package_dir, project_dir, ~/.cache,
    //   tmpdir, sandboxWriteDirs, ~/.nvm/versions) and the user-
    //   owned + already-existing invariants hold by construction;
    //   a failure means something deeper is broken and the
    //   sandbox can't deliver its contract.
    //
    // - **Best-effort (PATH-derived tool dirs):** failure is
    //   reported and the spawn proceeds. The common case is
    //   Win32 error 5 (ERROR_ACCESS_DENIED) on SYSTEM-owned tool
    //   dirs like `C:\Program Files\nodejs` — unprivileged
    //   `lpm.exe` can't modify their DACL. The AppContainer child
    //   ends up unable to read that subtree; if a lifecycle
    //   script actually needs it, the script's own failure (e.g.
    //   "'node' is not recognized as an internal or external
    //   command") comes first, followed by the directory and the
    //   setup that grants it.
    let grant = (access_mask, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE);
    let tree = match beneath {
        Some(base) => setup::GrantTree::open_below(base, root),
        None => setup::GrantTree::open(root),
    }
    .and_then(|tree| {
        tree.grant_root(sid, grant)?;
        Ok(tree)
    });
    let tree = match tree {
        Ok(tree) => tree,
        Err(e) if strict_root => return Err(e),
        // Don't walk — the root grant didn't land so descendants
        // can't be reached anyway.
        Err(AppContainerError::WriteDacl {
            win32_error: ERROR_ACCESS_DENIED,
            ..
        }) => return Ok(Some("this user can't change its permissions".to_owned())),
        // Like a link on PATH, a link in a writable folder that the path
        // passes through leads wherever it points, which another grant
        // may well reach.
        Err(AppContainerError::ReparsePointRoot { .. }) => return Ok(None),
        Err(e) => return Ok(Some(e.to_string())),
    };

    if tree.is_directory() {
        // The SID remains owned by the caller until the walk completes.
        let sid_address = sid as usize;
        visit_entries_below(root, &|path, link| {
            let granted = if link {
                tree.grant_link(path, sid_address as PSID)
            } else {
                tree.grant_entry(path, sid_address as PSID, grant)
            };
            if let Err(error) = granted {
                tracing::debug!(path = %path.display(), "skip DACL grant: {error}");
            }
        });
    }

    Ok(None)
}

/// What a failed script's output is told, after the script's own error,
/// about the PATH directories its sandbox couldn't read: a script that
/// ran a program from one fails with only the shell's "not recognized".
fn unreadable_tools_report(unreadable: &[(PathBuf, String)]) -> String {
    use std::fmt::Write as _;
    if unreadable.is_empty() {
        return String::new();
    }
    let mut report = String::from(
        "lpm-sandbox-helper: the sandbox couldn't give the script access to these directories on PATH:\n",
    );
    for (directory, reason) in unreadable {
        let _ = writeln!(report, "  {}: {reason}", directory.display());
    }
    report.push_str(
        "To let sandboxed scripts run programs from one, preview the permissions with \
         `lpm doctor sandbox-setup --tool-dir <directory>` and apply them from an \
         administrator terminal.\n",
    );
    report
}

/// The outermost of `writable` that holds `root` below it. Scripts can
/// change any directory inside a writable root but none above the
/// outermost one, so `root` is opened from there without following a
/// link. `None` for a root no writable root holds.
fn outermost_writable_ancestor<'a>(root: &Path, writable: &'a [PathBuf]) -> Option<&'a Path> {
    writable
        .iter()
        .map(PathBuf::as_path)
        .filter(|base| root != *base && root.starts_with(base))
        .min_by_key(|base| base.components().count())
}

/// Calls `visit` on every entry below `root`, with whether it is a link,
/// descending into its directories but not through a link, a few
/// directories' entries at a time in parallel. The listing goes by path,
/// so a name may lead elsewhere by the time `visit` sees it: `visit` must
/// open what it changes without following links.
///
/// Returns what it couldn't list or inspect, and so didn't visit; an entry
/// gone since it was listed isn't among them.
fn visit_entries_below(
    root: &Path,
    visit: &(dyn Fn(&Path, bool) + Sync),
) -> Vec<(PathBuf, std::io::Error)> {
    use rayon::prelude::*;
    static POOL: std::sync::OnceLock<Option<rayon::ThreadPool>> = std::sync::OnceLock::new();

    let unvisited = std::sync::Mutex::new(Vec::new());
    let skip = |path: PathBuf, error: std::io::Error| {
        tracing::debug!(path = %path.display(), "skip DACL walk: {error}");
        if error.kind() != std::io::ErrorKind::NotFound {
            unvisited
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((path, error));
        }
    };
    let step = |entry: std::fs::DirEntry| {
        let path = entry.path();
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                skip(path, error);
                return None;
            }
        };
        if is_link(&metadata) {
            visit(&path, true);
            return None;
        }
        visit(&path, false);
        metadata.is_dir().then_some(path)
    };
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(it) => it,
            Err(error) => {
                skip(dir, error);
                continue;
            }
        };
        let entries = entries
            .filter_map(|entry| entry.map_err(|error| skip(dir.clone(), error)).ok())
            .collect::<Vec<_>>();
        let children = if entries.len() > 1 {
            let pool = POOL.get_or_init(|| {
                rayon::ThreadPoolBuilder::new()
                    .num_threads(std::thread::available_parallelism().map_or(1, |n| n.get().min(4)))
                    .build()
                    .ok()
            });
            match pool {
                Some(pool) => {
                    pool.install(|| entries.into_par_iter().filter_map(step).collect::<Vec<_>>())
                }
                None => entries.into_iter().filter_map(step).collect(),
            }
        } else {
            entries.into_iter().filter_map(step).collect()
        };
        stack.extend(children);
    }
    unvisited
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn has_inheritable_appcontainer_access(path: &Path, access_mask: u32) -> bool {
    let mut sid_buffer = vec![0u8; 64];
    let Ok(packages) = build_capability_attr(WinBuiltinAnyPackageSid, &mut sid_buffer) else {
        return false;
    };
    let wide_path = to_wide_with_nul(path.as_os_str());
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the terminated path and initialized out parameters live through the call.
    let error = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if error != ERROR_SUCCESS {
        return false;
    }
    let _descriptor = LocalAllocGuard(descriptor as *mut _);
    if dacl.is_null() {
        return false;
    }
    let mut direct_access = 0;
    let mut file_access = 0;
    let mut directory_access = 0;
    let mapping = windows_sys::Win32::Security::GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS,
    };
    // SAFETY: the DACL belongs to the live security descriptor.
    for index in 0..unsafe { (*dacl).AceCount } as u32 {
        let mut ace: *mut std::ffi::c_void = ptr::null_mut();
        // SAFETY: the index is bounded by the valid ACL's AceCount.
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return false;
        }
        let header = ace as *const windows_sys::Win32::Security::ACE_HEADER;
        // SAFETY: each ACE starts with a header; only allow ACEs use ACCESS_ALLOWED_ACE.
        unsafe {
            if (*header).AceType != ACCESS_ALLOWED_ACE_TYPE {
                return false;
            }
            let allowed = ace as *const ACCESS_ALLOWED_ACE;
            if EqualSid(ptr::addr_of!((*allowed).SidStart) as PSID, packages.Sid) == 0 {
                continue;
            }
            let mut mask = (*allowed).Mask;
            windows_sys::Win32::Security::MapGenericMask(&mut mask, &mapping);
            let flags = (*header).AceFlags as u32;
            if flags & windows_sys::Win32::Security::INHERIT_ONLY_ACE == 0 {
                direct_access |= mask;
            }
            if flags & windows_sys::Win32::Security::NO_PROPAGATE_INHERIT_ACE == 0 {
                if flags & OBJECT_INHERIT_ACE != 0 {
                    file_access |= mask;
                }
                if flags & CONTAINER_INHERIT_ACE != 0 {
                    directory_access |= mask;
                }
            }
        }
    }
    [direct_access, file_access, directory_access]
        .into_iter()
        .all(|mask| mask & access_mask == access_mask)
}

/// A DACL with some of its ACEs left out, every other one copied
/// unchanged and in order.
struct FilteredDacl {
    acl: Vec<u32>,
    /// How many ACEs were left out.
    removed: usize,
    /// Whether one of them was inherited from the object's parent.
    inherited: bool,
}

fn dacl_without_allowed_aces_for_sid(
    path: &Path,
    old_dacl: *const ACL,
    sid: PSID,
) -> Result<FilteredDacl, AppContainerError> {
    // SAFETY: both SIDs are valid for the comparison.
    dacl_without_allowed_aces_where(path, old_dacl, |ace_sid| unsafe {
        EqualSid(ace_sid, sid) != 0
    })
}

/// `old_dacl` without the access-allowed ACEs whose SID `drops` picks.
fn dacl_without_allowed_aces_where(
    path: &Path,
    old_dacl: *const ACL,
    drops: impl Fn(PSID) -> bool,
) -> Result<FilteredDacl, AppContainerError> {
    dacl_without_aces_where(path, old_dacl, ACCESS_ALLOWED_ACE_TYPE, drops)
}

/// `old_dacl` without the ACEs of `ace_type` whose SID `drops` picks.
/// `ace_type` must be an allow or deny type: both share the
/// `ACCESS_ALLOWED_ACE` layout.
fn dacl_without_aces_where(
    path: &Path,
    old_dacl: *const ACL,
    ace_type: u8,
    drops: impl Fn(PSID) -> bool,
) -> Result<FilteredDacl, AppContainerError> {
    // SAFETY: `old_dacl` is non-null and owned by the live security descriptor.
    let old_acl_size = unsafe { (*old_dacl).AclSize } as usize;
    // Preserve ACL_REVISION_DS when the existing DACL contains object-specific ACEs.
    let acl_revision = unsafe { (*old_dacl).AclRevision } as u32;
    let mut filtered = vec![0u32; old_acl_size.div_ceil(std::mem::size_of::<u32>())];
    // SAFETY: the u32 backing storage is suitably aligned and large enough for the ACL.
    let initialized = unsafe {
        InitializeAcl(
            filtered.as_mut_ptr() as *mut ACL,
            (filtered.len() * std::mem::size_of::<u32>()) as u32,
            acl_revision,
        )
    };
    if initialized == 0 {
        return Err(AppContainerError::FilterDacl {
            path: path.to_path_buf(),
            win32_error: unsafe { GetLastError() },
        });
    }

    // SAFETY: the ACL header belongs to the security descriptor and is readable.
    let ace_count = unsafe { (*old_dacl).AceCount } as u32;
    let mut removed = 0;
    let mut inherited = false;
    for index in 0..ace_count {
        let mut ace: *mut std::ffi::c_void = ptr::null_mut();
        // SAFETY: `index` is bounded by the ACL's AceCount.
        let got_ace = unsafe { GetAce(old_dacl, index, &mut ace) };
        if got_ace == 0 {
            return Err(AppContainerError::FilterDacl {
                path: path.to_path_buf(),
                win32_error: unsafe { GetLastError() },
            });
        }
        let header = ace as *const windows_sys::Win32::Security::ACE_HEADER;
        // SAFETY: every ACE begins with a valid ACE_HEADER, and an allow or
        // deny ACE's SID starts at `SidStart`.
        let dropped = unsafe {
            (*header).AceType == ace_type && {
                let allowed = ace as *const ACCESS_ALLOWED_ACE;
                drops(ptr::addr_of!((*allowed).SidStart) as PSID)
            }
        };
        if dropped {
            removed += 1;
            // SAFETY: the header read above is still live.
            inherited |= u32::from(unsafe { (*header).AceFlags })
                & windows_sys::Win32::Security::INHERITED_ACE
                != 0;
            continue;
        }
        // SAFETY: the complete ACE byte range is valid and copied unchanged into the new ACL.
        let added = unsafe {
            AddAce(
                filtered.as_mut_ptr() as *mut ACL,
                acl_revision,
                u32::MAX,
                ace,
                (*header).AceSize as u32,
            )
        };
        if added == 0 {
            return Err(AppContainerError::FilterDacl {
                path: path.to_path_buf(),
                win32_error: unsafe { GetLastError() },
            });
        }
    }
    Ok(FilteredDacl {
        acl: filtered,
        removed,
        inherited,
    })
}

/// Whether `metadata`, read without following a link, is a link's: a name
/// surrogate, such as a symbolic link or a junction, which leads to another
/// name. Any other reparse point, such as a cloud file's placeholder or a
/// deduplicated file, holds its own data and is the entry itself.
fn is_link(metadata: &std::fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

/// Whether a reparse point tagged `tag` is a name surrogate, as
/// `IsReparseTagNameSurrogate` reads a tag.
const fn is_name_surrogate_tag(tag: u32) -> bool {
    tag & 0x2000_0000 != 0
}

/// Whether `handle`, opened without following a reparse point, whose
/// attributes are `attributes`, is a link (see [`is_link`]). A reparse
/// point whose tag can't be read counts as one.
fn opened_link(handle: HANDLE, attributes: u32) -> bool {
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return false;
    }
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: `handle` is open and `info` is writable storage of the size
    // the call is given.
    let read = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&raw mut info).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    read == 0 || is_name_surrogate_tag(info.ReparseTag)
}

// ── Attribute list (PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES) ──

/// Initialize the spawn's attribute list: `SECURITY_CAPABILITIES`, and
/// when `inherited` isn't empty, a handle list naming the only handles the
/// child inherits. Without one, `bInheritHandles` passes the child every
/// inheritable handle the helper holds, and the helper runs with the user's
/// full token.
///
/// The `sec_caps` pointer MUST outlive the attribute list — the
/// list stores a raw pointer into it, NOT a copy. Caller keeps the
/// struct alive on the stack until after `CreateProcessW` returns.
fn init_attribute_list(
    sec_caps: &mut SECURITY_CAPABILITIES,
    inherited: Box<[HANDLE]>,
    job: &ScriptJob,
) -> Result<AttrListGuard, AppContainerError> {
    let count = if inherited.is_empty() { 2 } else { 3 };
    // Two-call idiom: first call with NULL list + 0 size returns
    // the required size via *out; second call allocates the buffer
    // and initializes.
    let mut size: usize = 0;
    // SAFETY: list pointer is NULL on the sizing call; size is a
    // mut out param.
    unsafe {
        InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut size);
    }
    // The sizing call returns FALSE with last-error
    // ERROR_INSUFFICIENT_BUFFER (122). That's expected; we ignore
    // the BOOL return and trust the size.
    if size == 0 {
        let last = unsafe { GetLastError() };
        return Err(AppContainerError::InitAttrList { last_error: last });
    }
    let mut buf = vec![0u8; size].into_boxed_slice();
    let list: LPPROC_THREAD_ATTRIBUTE_LIST = buf.as_mut_ptr() as *mut _;
    // SAFETY: buf is sized to `size`; list points into it.
    let ok = unsafe { InitializeProcThreadAttributeList(list, count, 0, &mut size) };
    if ok == 0 {
        let last = unsafe { GetLastError() };
        return Err(AppContainerError::InitAttrList { last_error: last });
    }
    // From here the guard tears the list down on every return. Moving the
    // boxes into it leaves their heap storage, which the list points to, in place.
    let guard = AttrListGuard {
        _buf: buf,
        list,
        inherited,
        jobs: Box::new([job.as_raw()]),
    };
    // SAFETY: sec_caps is borrowed for the lifetime of the
    // attribute list; the caller keeps both alive together.
    let ok = unsafe {
        UpdateProcThreadAttribute(
            guard.list,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            sec_caps as *mut _ as *const _,
            std::mem::size_of::<SECURITY_CAPABILITIES>(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    if ok == 0 {
        let last = unsafe { GetLastError() };
        return Err(AppContainerError::UpdateAttrList { last_error: last });
    }
    // SAFETY: the handle array lives in the guard as long as the list,
    // and the Job it names is open through the process's creation.
    let ok = unsafe {
        UpdateProcThreadAttribute(
            guard.list,
            0,
            PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            guard.jobs.as_ptr().cast(),
            std::mem::size_of_val(&*guard.jobs),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    if ok == 0 {
        let last = unsafe { GetLastError() };
        return Err(AppContainerError::UpdateAttrList { last_error: last });
    }
    if guard.inherits_handles() {
        // SAFETY: the handle array lives in the guard as long as the list.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                guard.list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                guard.inherited.as_ptr().cast(),
                std::mem::size_of_val(&*guard.inherited),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            let last = unsafe { GetLastError() };
            return Err(AppContainerError::UpdateAttrList { last_error: last });
        }
    }
    Ok(guard)
}

// ── Job Object ───────────────────────────────────────────────────────

/// How long a run waits for the processes of its Job to end, once told to.
const JOB_END_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// The Job a run's script and everything it starts belong to. Closing
/// its last handle ends them, so they outlive neither the helper nor,
/// where the helper's caller made the Job, the two of them.
pub(crate) struct ScriptJob(std::os::windows::io::OwnedHandle);

impl ScriptJob {
    /// Makes a Job whose processes end with its last handle. One with a
    /// `name` can be opened by another process of the session; a name
    /// already in use is an error, as that Job is somebody else's.
    pub(crate) fn create(name: Option<&str>) -> Result<Self, AppContainerError> {
        use std::os::windows::io::FromRawHandle as _;

        let wide_name = name.map(str_to_wide_with_nul);
        // SAFETY: the name is null-terminated and lives through the call,
        // or is NULL for an unnamed Job. The error is cleared first so
        // that what is read afterwards is this call's.
        let (job, last) = unsafe {
            SetLastError(ERROR_SUCCESS);
            let job = CreateJobObjectW(
                ptr::null(),
                wide_name.as_ref().map_or(ptr::null(), |name| name.as_ptr()),
            );
            (job, GetLastError())
        };
        if job.is_null() {
            return Err(AppContainerError::CreateJob { last_error: last });
        }
        // SAFETY: the call returned a handle nothing else owns.
        let job = Self(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(job.cast()) });
        if name.is_some() && last == ERROR_ALREADY_EXISTS {
            return Err(AppContainerError::CreateJob { last_error: last });
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: info is stack-local and lives for the call.
        let ok = unsafe {
            SetInformationJobObject(
                job.as_raw(),
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            let last = unsafe { GetLastError() };
            return Err(AppContainerError::ConfigureJob { last_error: last });
        }
        Ok(job)
    }

    /// Opens the Job another process made under `name` and still holds.
    pub(crate) fn open(name: &str) -> Result<Self, AppContainerError> {
        use std::os::windows::io::FromRawHandle as _;

        let wide_name = str_to_wide_with_nul(name);
        // SAFETY: the name is null-terminated and lives through the call.
        let job = unsafe { OpenJobObjectW(JOB_ACCESS, 0, wide_name.as_ptr()) };
        if job.is_null() {
            let last = unsafe { GetLastError() };
            return Err(AppContainerError::OpenJob {
                name: name.to_owned(),
                last_error: last,
            });
        }
        // SAFETY: the call returned a handle nothing else owns.
        Ok(Self(unsafe {
            std::os::windows::io::OwnedHandle::from_raw_handle(job.cast())
        }))
    }

    pub(crate) fn as_raw(&self) -> HANDLE {
        use std::os::windows::io::AsRawHandle as _;

        self.0.as_raw_handle().cast()
    }

    pub(crate) fn active_processes(&self) -> Result<u32, AppContainerError> {
        Ok(self.counted()?.ActiveProcesses)
    }

    /// How many processes the Job has held in all, those that ended
    /// among them.
    pub(crate) fn processes_ever(&self) -> Result<u32, AppContainerError> {
        Ok(self.counted()?.TotalProcesses)
    }

    fn counted(&self) -> Result<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, AppContainerError> {
        let mut counted: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `counted` is a stack-local of the size passed.
        let ok = unsafe {
            QueryInformationJobObject(
                self.as_raw(),
                JobObjectBasicAccountingInformation,
                &mut counted as *mut _ as *mut _,
                std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            let last = unsafe { GetLastError() };
            return Err(AppContainerError::QueryJob { last_error: last });
        }
        Ok(counted)
    }

    /// Starts the end of every process the Job holds now.
    fn tell_every_process_to_end(&self) -> Result<(), AppContainerError> {
        // SAFETY: the job handle is open.
        if unsafe { TerminateJobObject(self.as_raw(), 1) } == 0 {
            let last = unsafe { GetLastError() };
            return Err(AppContainerError::EndJob { last_error: last });
        }
        Ok(())
    }

    /// Ends every process the Job still holds and returns once none is
    /// left, or fails when one still is after `limit`. Ending a process
    /// only starts its end, so the Job is asked until it counts none. It
    /// is told again each time: a process that was being created while
    /// the Job ended its others joins it afterwards. A process that has
    /// exited keeps the exit code it had.
    pub(crate) fn end_every_process(
        &self,
        limit: std::time::Duration,
    ) -> Result<(), AppContainerError> {
        let started = std::time::Instant::now();
        let mut pause = std::time::Duration::from_millis(1);
        loop {
            self.tell_every_process_to_end()?;
            let active = self.active_processes()?;
            if active == 0 {
                return Ok(());
            }
            if started.elapsed() >= limit {
                return Err(AppContainerError::JobNotEmpty {
                    active,
                    waited_secs: limit.as_secs() + u64::from(limit.subsec_nanos() > 0),
                });
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(std::time::Duration::from_millis(50));
        }
    }
}

// ── Stdio handles ────────────────────────────────────────────────────

/// The three child stdio handles, ready to drop into
/// `STARTUPINFOW.hStd*`. `_owned` keeps any helper-opened NUL
/// handles alive until after `CreateProcessW` returns.
struct ChildStdio {
    stdin: HANDLE,
    stdout: HANDLE,
    stderr: HANDLE,
    /// NUL handles we opened ourselves (Null mode). Closed via
    /// `Drop` on this struct after the spawn completes.
    _owned: Vec<HandleGuard>,
}

impl ChildStdio {
    /// The distinct inheritable handles among the child's stdio, which the
    /// handle list passes and nothing else. A handle that can't be inherited
    /// stays out of the list, which would otherwise fail the spawn.
    fn inherited_handles(&self) -> Box<[HANDLE]> {
        let mut handles = Vec::with_capacity(3);
        for handle in [self.stdin, self.stdout, self.stderr] {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE || handles.contains(&handle) {
                continue;
            }
            let mut flags = 0;
            // SAFETY: GetHandleInformation only reads the flags of a handle this process holds.
            if unsafe { GetHandleInformation(handle, &mut flags) } != 0
                && flags & HANDLE_FLAG_INHERIT != 0
            {
                handles.push(handle);
            }
        }
        handles.into_boxed_slice()
    }
}

fn open_stdio_handles(args: &HelperArgs) -> Result<ChildStdio, AppContainerError> {
    let mut owned: Vec<HandleGuard> = Vec::new();
    let stdin = stdio_handle(args.stdio_stdin, "stdin", &mut owned)?;
    let stdout = stdio_handle(args.stdio_stdout, "stdout", &mut owned)?;
    let stderr = stdio_handle(args.stdio_stderr, "stderr", &mut owned)?;
    Ok(ChildStdio {
        stdin,
        stdout,
        stderr,
        _owned: owned,
    })
}

fn stdio_handle(
    mode: StdioMode,
    role: &'static str,
    owned: &mut Vec<HandleGuard>,
) -> Result<HANDLE, AppContainerError> {
    match mode {
        // Inherit and Piped are observationally identical from the
        // helper's perspective: in both cases the parent connected
        // our stdio (terminal or pipe) and we forward it to the
        // child by passing the same handles. The distinction
        // matters only on the parent side, which already wired the
        // pipe vs the terminal into the helper's stdio when it
        // spawned us.
        StdioMode::Inherit | StdioMode::Piped => {
            let id = match role {
                "stdin" => STD_INPUT_HANDLE,
                "stdout" => STD_OUTPUT_HANDLE,
                "stderr" => STD_ERROR_HANDLE,
                _ => unreachable!("role must be stdin/stdout/stderr"),
            };
            // SAFETY: GetStdHandle is documented to accept the
            // three STD_*_HANDLE constants and return a non-owning
            // handle that the helper already owns through inheritance.
            let h = unsafe { GetStdHandle(id) };
            // Ensure the handle is inheritable so CreateProcessW
            // with bInheritHandles=TRUE actually passes it. The CRT
            // sets up std handles this way by default but a
            // misbehaving parent could have cleared the flag.
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                unsafe {
                    SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
                }
            }
            Ok(h)
        }
        StdioMode::Null => {
            // Open NUL with inheritable bInheritHandle so CreateProcessW
            // passes it to the child.
            let wide = str_to_wide_with_nul("NUL");
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: ptr::null_mut(),
                bInheritHandle: 1,
            };
            let (access, share) = if role == "stdin" {
                (FILE_GENERIC_READ, FILE_SHARE_READ)
            } else {
                (
                    FILE_GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                )
            };
            // SAFETY: wide lives; sa lives.
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    access,
                    share,
                    &sa,
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE {
                let last = unsafe { GetLastError() };
                return Err(AppContainerError::OpenNul {
                    role,
                    last_error: last,
                });
            }
            owned.push(HandleGuard(h));
            Ok(h)
        }
    }
}

/// Build the Unicode environment block: `KEY=VALUE\0KEY=VALUE\0...\0\0`.
///
/// When `env_clear` is false the helper's own env is the base layer
/// (parent inherited from grandparent, so this is the lpm-rs
/// process env). Explicit `--env` entries are merged on top —
/// duplicates from `--env` override the inherited value, mirroring
/// `Command::env` semantics.
fn build_environment_block(envs: &[OsString], env_clear: bool) -> Vec<u16> {
    use std::collections::BTreeMap;
    // BTreeMap so the resulting env block is sorted by key — same
    // ordering CRTs expect and easier to diff in tests. Windows
    // doesn't require sorted env, but stable order avoids spurious
    // diffs.
    //
    // **Case-insensitive dedup.** Windows env-var lookups are
    // case-insensitive at the CRT layer (`getenv` ignores case),
    // but a Rust `BTreeMap<OsString, _>` treats `PATH` and `Path`
    // as separate keys. If we don't dedup case-insensitively, both
    // entries flow into the child's env block and which one the
    // CRT returns is then a function of CRT internals (in
    // practice the first one wins for `getenv`, but other code
    // paths — including some node-gyp/python tooling — read the
    // raw env block and pick the last match). Either way, the
    // override contract documented at
    // [`crate::commands::rebuild`]'s `find_env_case_insensitive`
    // helper is broken. Match that precedent here.
    //
    // Map: lower-cased key → (original-case key, value). Last
    // insertion wins for both the override semantics AND the
    // casing in the emitted block.
    let mut combined: BTreeMap<String, (OsString, OsString)> = BTreeMap::new();
    if !env_clear {
        for (k, v) in std::env::vars_os() {
            let lower = k.to_string_lossy().to_ascii_lowercase();
            combined.insert(lower, (k, v));
        }
    }
    for entry in envs {
        if let Some((k, v)) = split_env_entry(entry) {
            let lower = k.to_string_lossy().to_ascii_lowercase();
            combined.insert(lower, (k, v));
        }
    }
    let mut wide: Vec<u16> = Vec::new();
    for (k, v) in combined.values() {
        wide.extend(k.encode_wide());
        wide.push(b'=' as u16);
        wide.extend(v.encode_wide());
        wide.push(0);
    }
    // Final double-NUL terminator.
    wide.push(0);
    wide
}

// ── Wide-string helpers ──────────────────────────────────────────────

fn process_working_directory(path: &Path, program: &OsStr) -> Result<PathBuf, AppContainerError> {
    use std::os::windows::ffi::OsStringExt as _;
    use std::path::{Component, Prefix};

    let is_cmd = Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("cmd.exe") || name.eq_ignore_ascii_case("cmd")
        });
    if !is_cmd {
        return Ok(path.to_path_buf());
    }
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return Ok(path.to_path_buf());
    };
    let failure = |source| AppContainerError::WorkingDirectory {
        path: path.to_path_buf(),
        source,
    };
    match prefix.kind() {
        Prefix::Disk(_) => Ok(path.to_path_buf()),
        Prefix::VerbatimDisk(_) => {
            // CMD mistakes the extended drive prefix for UNC and changes to C:\Windows.
            // Verify equivalence so stripping it cannot redirect trailing-dot or reserved paths.
            let wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
            let ordinary = PathBuf::from(OsString::from_wide(&wide[4..]));
            if ordinary.canonicalize().map_err(failure)? != path.canonicalize().map_err(failure)? {
                return Err(failure(std::io::Error::other(
                    "CMD cannot represent this directory without changing its meaning",
                )));
            }
            Ok(ordinary)
        }
        _ => Err(failure(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "CMD requires a local drive working directory; use a local project directory",
        ))),
    }
}

fn str_to_wide_with_nul(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

fn to_wide_with_nul(s: &OsStr) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_wide().collect();
    v.push(0);
    v
}

// ── Tests ────────────────────────────────────────────────────────────

/// Makes `path` one the test process can read but not change while it
/// runs [`without_privileges`], as `C:\Program Files` is to an
/// administrator. Entries it inherits become its own, a grant among them;
/// the Administrators, SYSTEM and the user then lose theirs; and only
/// reading is left, to the user and, through OWNER RIGHTS, to the owner,
/// which for an elevated test is the Administrators.
#[cfg(test)]
fn lock_directory_for_test(path: &Path) {
    let user = setup::current_user_sid().unwrap();
    let icacls = |args: &[&str]| {
        let output = std::process::Command::new("icacls.exe")
            .arg(path)
            .args(args)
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
    assert!(!without_privileges(|| setup::can_change_permissions(path)));
}

/// Runs `run` on this thread with every privilege disabled but the one
/// every account holds. Hosted CI administrators hold backup and restore
/// privileges that let them open any directory to change its DACL, so a
/// test that needs one it can't change runs its check here. Other threads
/// keep the process token.
#[cfg(test)]
fn without_privileges<T>(run: impl FnOnce() -> T) -> T {
    use windows_sys::Win32::Foundation::LUID;
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, ImpersonateSelf, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
        RevertToSelf, SE_PRIVILEGE_ENABLED, SecurityImpersonation, TOKEN_ADJUST_PRIVILEGES,
        TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    struct RevertImpersonation;
    impl Drop for RevertImpersonation {
        fn drop(&mut self) {
            // SAFETY: impersonation was established on this thread only.
            unsafe { RevertToSelf() };
        }
    }
    // SAFETY: ImpersonateSelf takes no pointers.
    assert_ne!(unsafe { ImpersonateSelf(SecurityImpersonation) }, 0);
    let _revert = RevertImpersonation;
    let mut token = ptr::null_mut();
    // SAFETY: this thread is impersonating; token is an initialized output slot.
    assert_ne!(
        unsafe {
            OpenThreadToken(
                GetCurrentThread(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                1,
                &mut token,
            )
        },
        0
    );
    let token = HandleGuard(token);
    // SAFETY: disable-all ignores the new-state and output buffers, which are null.
    assert_ne!(
        unsafe {
            AdjustTokenPrivileges(
                token.as_raw(),
                1,
                ptr::null(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        },
        0
    );
    // Without "bypass traverse checking" Windows gives no handle its final
    // path, so no path could be made canonical, whatever its permissions.
    let name = str_to_wide_with_nul("SeChangeNotifyPrivilege");
    let mut traverse = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: the name is terminated and `traverse` is an initialized output slot.
    assert_ne!(
        unsafe { LookupPrivilegeValueW(ptr::null(), name.as_ptr(), &mut traverse) },
        0
    );
    let kept = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: traverse,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: `kept` is a one-entry list that outlives the call, and no
    // previous state is asked for.
    assert_ne!(
        unsafe {
            AdjustTokenPrivileges(
                token.as_raw(),
                0,
                &kept,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        },
        0
    );
    // The call succeeds for a token that doesn't hold the privilege, and
    // says so only here.
    assert_eq!(
        unsafe { GetLastError() },
        ERROR_SUCCESS,
        "the test's token holds no bypass-traverse privilege to keep"
    );
    run()
}

#[cfg(test)]
mod tests {
    use super::*;

    use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
    use windows_sys::Win32::Security::GetLengthSid;
    use windows_sys::Win32::Security::{
        GetFileSecurityW, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_AUTO_INHERITED, SE_DACL_PROTECTED,
        UNPROTECTED_DACL_SECURITY_INFORMATION,
    };

    #[test]
    fn the_process_that_started_this_one_is_found_running_and_older() {
        use std::os::windows::io::AsRawHandle;

        let caller = Caller::of_this_process();
        let Caller::Running(handle) = &caller else {
            panic!("the test runner started this process and waits for it");
        };
        // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing.
        let this = creation_time(unsafe { GetCurrentProcess() }).unwrap();
        assert!(creation_time(handle.as_raw()).unwrap() < this);
        assert!(!caller.has_ended());

        let mut child = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "exit 3"])
            .spawn()
            .unwrap();
        assert!(
            !caller.ends_before(child.as_raw_handle() as HANDLE).unwrap(),
            "a child that exits while the caller runs went first"
        );
        assert_eq!(child.wait().unwrap().code(), Some(3));
        assert!(Caller::Ended.has_ended());
        assert!(!Caller::Unknown.has_ended());
    }

    #[test]
    fn a_run_stops_at_a_secret_it_cannot_deny_and_at_no_other() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = tmp.path().join(".env");
        std::fs::write(&secret, "TOKEN=1").unwrap();
        let listed = [secret.clone(), tmp.path().join(".env.local")];

        refuse_secrets_that_cannot_be_denied(&listed).unwrap();

        lock_directory_for_test(&secret);
        let stopped = without_privileges(|| refuse_secrets_that_cannot_be_denied(&listed));
        assert!(
            matches!(&stopped, Err(AppContainerError::WriteDacl { path, .. }) if *path == secret),
            "{stopped:?}"
        );
    }

    /// `path`'s self-relative security descriptor with its DACL, as stored.
    fn security_descriptor(path: &Path) -> Vec<u32> {
        let wide_path = to_wide_with_nul(path.as_os_str());
        let mut length = 0;
        // SAFETY: the sizing call supplies a null buffer of length zero.
        unsafe {
            GetFileSecurityW(
                wide_path.as_ptr(),
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                0,
                &mut length,
            );
        }
        assert_ne!(
            length,
            0,
            "size the security descriptor of {}",
            path.display()
        );
        let mut descriptor = vec![0u32; (length as usize).div_ceil(std::mem::size_of::<u32>())];
        // SAFETY: the aligned buffer holds at least `length` bytes.
        let read = unsafe {
            GetFileSecurityW(
                wide_path.as_ptr(),
                DACL_SECURITY_INFORMATION,
                descriptor.as_mut_ptr().cast(),
                length,
                &mut length,
            )
        };
        assert_ne!(
            read,
            0,
            "read the security descriptor of {}",
            path.display()
        );
        descriptor
    }

    /// The raw bytes of each ACE in `path`'s DACL, in order.
    fn aces(path: &Path) -> Vec<Vec<u8>> {
        let wide_path = to_wide_with_nul(path.as_os_str());
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: the terminated path and the initialized out parameters live through the call.
        let error = unsafe {
            GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(error, ERROR_SUCCESS, "read the DACL of {}", path.display());
        let _descriptor = LocalAllocGuard(descriptor as *mut _);
        // SAFETY: the DACL and its ACEs belong to the live descriptor.
        (0..unsafe { (*dacl).AceCount } as u32)
            .map(|index| unsafe {
                let mut ace = ptr::null_mut();
                assert_ne!(GetAce(dacl, index, &mut ace), 0);
                let header = ace as *const windows_sys::Win32::Security::ACE_HEADER;
                std::slice::from_raw_parts(ace.cast::<u8>(), (*header).AceSize as usize).to_vec()
            })
            .collect()
    }

    fn denies(path: &Path, sid: PSID) -> bool {
        // An allow or deny ACE is its 4-byte header, a 4-byte mask, then the SID.
        aces(path).iter().any(|ace| {
            ace[0] == ACCESS_DENIED_ACE_TYPE
                // SAFETY: both SIDs are valid for the comparison.
                && unsafe { EqualSid(ace.as_ptr().add(8) as PSID, sid) != 0 }
        })
    }

    pub(super) fn make_junction(link: &Path, target: &Path) {
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    /// `path`, a link as itself, opened for `access` to its permissions.
    fn open_as_itself(path: &Path, access: u32) -> HandleGuard {
        let wide = to_wide_with_nul(path.as_os_str());
        // SAFETY: the path is NUL-terminated and no handle is inherited.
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
        assert_ne!(raw, INVALID_HANDLE_VALUE, "open {}", path.display());
        HandleGuard(raw)
    }

    /// `path`'s DACL as stored, a link's its own, in SDDL with the flags
    /// that say how it inherits. Where `GetSecurityInfo` shows a DACL kept
    /// from before automatic inheritance as automatic inheritance would
    /// have made it, this shows it as it is.
    pub(super) fn stored_dacl(path: &Path) -> String {
        use windows_sys::Win32::Security::GetKernelObjectSecurity;
        use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
        let handle = open_as_itself(path, READ_CONTROL);
        let mut length = 0;
        // SAFETY: the sizing call supplies a null buffer of length zero.
        unsafe {
            GetKernelObjectSecurity(
                handle.as_raw(),
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                0,
                &mut length,
            );
        }
        let mut descriptor = vec![0u32; (length as usize).div_ceil(std::mem::size_of::<u32>())];
        // SAFETY: the aligned buffer holds at least `length` bytes.
        let read = unsafe {
            GetKernelObjectSecurity(
                handle.as_raw(),
                DACL_SECURITY_INFORMATION,
                descriptor.as_mut_ptr().cast(),
                length,
                &mut length,
            )
        };
        assert_ne!(read, 0, "read the DACL of {}", path.display());
        dacl_sddl(descriptor.as_mut_ptr().cast(), path)
    }

    /// The DACL of `descriptor`, `path`'s, as Windows writes it in SDDL.
    fn dacl_sddl(
        descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
        path: &Path,
    ) -> String {
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
        };
        let mut text = ptr::null_mut();
        // SAFETY: the descriptor is live for the synchronous conversion.
        let converted = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                ptr::null_mut(),
            )
        };
        assert_ne!(converted, 0, "write the DACL of {} as SDDL", path.display());
        let _text = LocalAllocGuard(text.cast());
        // SAFETY: the string is NUL-terminated, and the units before the NUL
        // are initialized.
        unsafe {
            let length = (0..).take_while(|&at| *text.add(at) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
        }
    }

    /// Stores, as each of `paths`' DACL, the one a CI runner's temporary
    /// folders hold: full access for SYSTEM, the administrators and this
    /// user, each passed on to what is made inside a folder, as entries of
    /// its own. A parent given it hands down the very entries its children
    /// then hold of their own, as a DACL kept from before automatic
    /// inheritance does.
    pub(super) fn keep_from_before_auto_inheritance(paths: &[&Path]) {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::SetKernelObjectSecurity;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, READ_CONTROL, WRITE_DAC,
        };
        let user = setup::current_user_sid().unwrap();
        for path in paths {
            let attributes = std::fs::symlink_metadata(path).unwrap().file_attributes();
            // What a folder passes on to a file holds no inheritance of its own.
            let passed_on = if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                "OICI"
            } else {
                ""
            };
            let sddl = format!(
                "D:(A;{passed_on};FA;;;SY)(A;{passed_on};FA;;;BA)(A;{passed_on};FA;;;{user})"
            );
            let wide = to_wide_with_nul(OsStr::new(&sddl));
            let mut descriptor = ptr::null_mut();
            // SAFETY: the SDDL is NUL-terminated and the descriptor is an output.
            let made = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    ptr::null_mut(),
                )
            };
            assert_ne!(made, 0, "{sddl}");
            let _descriptor = LocalAllocGuard(descriptor);
            // Windows writes some SIDs by name, the built-in administrator
            // as `LA` for one, so what is stored is compared with how it
            // writes this descriptor.
            let expected = dacl_sddl(descriptor, path);
            let handle = open_as_itself(path, READ_CONTROL | WRITE_DAC);
            // SAFETY: the handle is open for WRITE_DAC and the descriptor is
            // live; it asks for no automatic inheritance, so it is stored as it is.
            let written = unsafe {
                SetKernelObjectSecurity(handle.as_raw(), DACL_SECURITY_INFORMATION, descriptor)
            };
            assert_ne!(written, 0, "store the DACL of {}", path.display());
            assert_eq!(stored_dacl(path), expected, "{}", path.display());
        }
    }

    #[test]
    fn a_grant_below_a_tree_does_not_follow_a_junction_swapped_in_after_listing() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tree");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(root.join("plant")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let victim = outside.join("victim.txt");
        std::fs::write(&victim, b"outside the tree").unwrap();
        let before = aces(&victim);
        let sid = create_or_reuse_appcontainer_sid("LpmGrantJunctionSwapTest").unwrap();
        let tree = setup::GrantTree::open(&root).unwrap();

        // The walk listed `plant` as a directory; a script running at the
        // same time made it a junction before its entries were granted.
        std::fs::remove_dir(root.join("plant")).unwrap();
        make_junction(&root.join("plant"), &outside);
        let result = tree.grant_entry(
            &root.join("plant").join("victim.txt"),
            sid.0,
            (
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            ),
        );

        assert!(
            matches!(result, Err(AppContainerError::ReparsePointRoot { .. })),
            "{result:?}"
        );
        assert_eq!(
            aces(&victim),
            before,
            "the grant followed a junction out of its tree"
        );
    }

    #[test]
    fn a_root_inside_a_writable_tree_is_not_reached_through_a_junction_swapped_into_it() {
        let tmp = tempfile::tempdir().unwrap();
        let wrapper = tmp.path().join("wrapper");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(wrapper.join("node_modules").join("pkg")).unwrap();
        std::fs::create_dir_all(outside.join("pkg")).unwrap();
        let before = aces(&outside.join("pkg"));
        let sid = create_or_reuse_appcontainer_sid("LpmGrantRootBelowJunctionTest").unwrap();

        // An earlier script, which could write the wrapper, swapped the
        // directory holding this run's package root for a junction.
        std::fs::remove_dir_all(wrapper.join("node_modules")).unwrap();
        make_junction(&wrapper.join("node_modules"), &outside);
        let package = wrapper.join("node_modules").join("pkg");
        let writable = [wrapper, package.clone()];
        let result = grant_dacl_ace_to_tree(
            &package,
            outermost_writable_ancestor(&package, &writable),
            sid.0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            true,
        );

        assert!(
            matches!(result, Err(AppContainerError::ReparsePointRoot { .. })),
            "{result:?}"
        );
        assert_eq!(
            aces(&outside.join("pkg")),
            before,
            "the grant followed a junction out of the writable tree"
        );
    }

    #[test]
    fn a_root_inside_a_writable_tree_is_granted_from_that_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let wrapper = tmp.path().join("wrapper");
        let package = wrapper.join("node_modules").join("pkg");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(package.join("index.js"), b"").unwrap();
        let before = aces(&package.join("index.js"));
        let sid = create_or_reuse_appcontainer_sid("LpmGrantRootBelowWritableTest").unwrap();

        grant_dacl_ace_to_tree(&package, Some(&wrapper), sid.0, FILE_GENERIC_READ, true).unwrap();

        assert_ne!(
            aces(&package.join("index.js")),
            before,
            "the package's files were not granted"
        );
    }

    #[test]
    fn a_root_is_opened_from_the_outermost_writable_root_holding_it() {
        let wrapper = PathBuf::from(r"C:\p\.lpm\wrappers\a@1");
        let package = wrapper.join("node_modules").join("a");
        let scratch = PathBuf::from(r"C:\t\s");
        let writable = [package.clone(), wrapper.clone(), scratch.clone()];

        assert_eq!(
            outermost_writable_ancestor(&package, &writable),
            Some(wrapper.as_path())
        );
        assert_eq!(
            outermost_writable_ancestor(&scratch.join("bin"), &writable),
            Some(scratch.as_path())
        );
        assert_eq!(outermost_writable_ancestor(&wrapper, &writable), None);
        assert_eq!(
            outermost_writable_ancestor(Path::new(r"C:\p"), &writable),
            None
        );
    }

    #[test]
    fn concurrent_secret_denials_never_undo_each_other_and_leave_the_dacl_as_found() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = tmp.path().join(".env");
        std::fs::write(&secret, b"DUMMY ONLY").unwrap();
        let original = aces(&secret);
        let first = create_or_reuse_appcontainer_sid("LpmSecretDenialFirstTest").unwrap();
        let second = create_or_reuse_appcontainer_sid("LpmSecretDenialSecondTest").unwrap();

        let mut first_run = SecretDenial::apply(&secret, first.0).unwrap().unwrap();
        let mut second_run = SecretDenial::apply(&secret, second.0).unwrap().unwrap();
        first_run.remove().unwrap();

        assert!(
            denies(&secret, second.0),
            "the first run's cleanup lifted the denial of a run still in progress"
        );
        assert!(!denies(&secret, first.0));
        second_run.remove().unwrap();
        assert_eq!(aces(&secret), original);
    }

    #[test]
    fn the_child_inherits_each_inheritable_stdio_handle_once_and_nothing_else() {
        let open_nul = |inheritable: bool| {
            let attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: ptr::null_mut(),
                bInheritHandle: i32::from(inheritable),
            };
            let wide = str_to_wide_with_nul("NUL");
            // SAFETY: the name and attributes live through the call.
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    &attributes,
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };
            assert_ne!(handle, INVALID_HANDLE_VALUE);
            handle
        };
        let shared = open_nul(true);
        let private = open_nul(false);
        let stdio = ChildStdio {
            stdin: shared,
            stdout: shared,
            stderr: private,
            _owned: vec![HandleGuard(shared), HandleGuard(private)],
        };

        assert_eq!(&*stdio.inherited_handles(), &[shared]);
    }

    #[test]
    fn cmd_working_directory_rejects_paths_that_change_when_the_prefix_is_removed() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let ordinary = root.join("project");
        let extended_only = root.join("project.");
        std::fs::create_dir(&ordinary).unwrap();
        std::fs::create_dir(&extended_only).unwrap();
        assert!(process_working_directory(&extended_only, OsStr::new("cmd.exe")).is_err());
        assert_eq!(
            process_working_directory(&extended_only, OsStr::new("node.exe")).unwrap(),
            extended_only
        );
        assert!(
            process_working_directory(Path::new(r"\\server\share\project"), OsStr::new("CMD.EXE"))
                .is_err()
        );
    }

    #[test]
    fn build_environment_block_emits_sorted_key_equals_value_with_terminators() {
        let envs = vec![OsString::from("FOO=bar"), OsString::from("ALPHA=1")];
        let block = build_environment_block(&envs, true);
        // Trailing double-NUL terminator: the last entry's NUL +
        // the block terminator.
        assert_eq!(block[block.len() - 1], 0);
        let s = String::from_utf16_lossy(&block);
        // BTreeMap sort → ALPHA first.
        assert!(
            s.starts_with("ALPHA=1\u{0}FOO=bar\u{0}\u{0}"),
            "block: {s:?}",
        );
    }

    #[test]
    fn build_environment_block_dedups_keys_case_insensitively_last_casing_wins() {
        // Caller-supplied env contains both `PATH` and `Path` —
        // pre-fix this produced two entries in the env block and
        // the lifecycle child's CRT lookup was order-of-insertion
        // dependent. Post-fix: the LAST insertion's casing AND
        // value wins.
        let envs = vec![
            OsString::from("PATH=/first"),
            OsString::from("Path=/second"),
        ];
        let block = build_environment_block(&envs, true);
        let s = String::from_utf16_lossy(&block);
        // Only ONE entry for the logical key — the last-casing
        // form should be `Path` with value `/second`.
        let path_entries: Vec<&str> = s
            .split('\u{0}')
            .filter(|seg| {
                seg.eq_ignore_ascii_case("PATH=/first") || seg.eq_ignore_ascii_case("Path=/second")
            })
            .collect();
        // Strict equality on the surviving entry's casing + value.
        assert_eq!(
            path_entries.len(),
            1,
            "case-insensitive dedup must leave exactly one PATH entry; got {path_entries:?} in block: {s:?}",
        );
        assert_eq!(
            path_entries[0], "Path=/second",
            "last-insertion casing AND value must win; got {:?}",
            path_entries[0],
        );
    }

    #[test]
    fn build_environment_block_with_env_clear_skips_inherited_vars() {
        // Sentinel name that's vanishingly unlikely to exist in the
        // ambient env. Set + verify it appears WITHOUT env_clear and
        // is absent WITH env_clear.
        let sentinel = "LPM_HELPER_TEST_SENTINEL_DO_NOT_USE";
        // SAFETY: tests are single-threaded by default; the
        // workspace doesn't `set_var` from concurrent threads.
        unsafe {
            std::env::set_var(sentinel, "yes");
        }
        let block_with_inherit = build_environment_block(&[], false);
        let block_cleared = build_environment_block(&[], true);
        unsafe {
            std::env::remove_var(sentinel);
        }
        let s_inherit = String::from_utf16_lossy(&block_with_inherit);
        let s_cleared = String::from_utf16_lossy(&block_cleared);
        assert!(
            s_inherit.contains(sentinel),
            "without env_clear, helper's env must be inherited: {s_inherit:?}",
        );
        assert!(
            !s_cleared.contains(sentinel),
            "with env_clear, helper's env must NOT be inherited: {s_cleared:?}",
        );
    }

    #[test]
    fn create_or_reuse_appcontainer_sid_returns_stable_sid_across_calls() {
        // The first call creates the profile; the second hits the
        // ERROR_ALREADY_EXISTS path and derives the same SID.
        // Both calls must succeed; their SIDs must compare equal.
        let name = "LpmHelperUnitTest";
        let a = create_or_reuse_appcontainer_sid(name).expect("first call");
        let b = create_or_reuse_appcontainer_sid(name).expect("second call");
        // Compare SIDs byte-by-byte via GetLengthSid + memcmp. PSIDs
        // are well-known group SIDs of equal length when derived
        // from the same name.
        let len_a = unsafe { GetLengthSid(a.0) };
        let len_b = unsafe { GetLengthSid(b.0) };
        assert_eq!(len_a, len_b, "SID lengths must match across calls");
        assert!(len_a > 0);
        let bytes_a = unsafe { std::slice::from_raw_parts(a.0 as *const u8, len_a as usize) };
        let bytes_b = unsafe { std::slice::from_raw_parts(b.0 as *const u8, len_b as usize) };
        assert_eq!(
            bytes_a, bytes_b,
            "AppContainer SID for the same name must be stable across calls",
        );
    }

    #[test]
    fn ephemeral_profile_cleanup_allows_clean_recreation() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let name = format!("LpmHelperCleanup{:x}{unique:x}", std::process::id());

        let sid = create_or_reuse_appcontainer_sid(&name).expect("create profile");
        drop(sid);
        let mut cleanup = AppContainerProfileCleanup::new(&name, true);
        cleanup.delete().expect("delete profile");

        let recreated = create_or_reuse_appcontainer_sid(&name).expect("recreate deleted profile");
        drop(recreated);
        let mut cleanup = AppContainerProfileCleanup::new(&name, true);
        cleanup.delete().expect("delete recreated profile");
    }

    #[test]
    fn grant_dacl_ace_to_tree_silently_skips_nonexistent_root() {
        let nonexistent =
            std::env::temp_dir().join("lpm-helper-test-nonexistent-path-12345-do-not-create");
        assert!(!nonexistent.exists());
        let sid =
            create_or_reuse_appcontainer_sid("LpmHelperSkipNonexistentTest").expect("derive SID");
        grant_dacl_ace_to_tree(
            &nonexistent,
            None,
            sid.0,
            FILE_GENERIC_READ,
            /* strict_root */ true,
        )
        .expect("nonexistent path must be a no-op skip, not error");
    }

    #[test]
    fn best_effort_dacl_grants_preserve_existing_application_package_access() {
        let tmp = tempfile::tempdir().unwrap();
        let mut buffer = vec![0u8; 64];
        let packages = build_capability_attr(WinBuiltinAnyPackageSid, &mut buffer).unwrap();
        let mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        setup::update_ace(
            tmp.path(),
            packages.Sid,
            Some((mask, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)),
        )
        .unwrap();
        assert!(has_inheritable_appcontainer_access(tmp.path(), mask));
        assert!(!has_inheritable_appcontainer_access(
            tmp.path(),
            mask | FILE_GENERIC_WRITE
        ));
        let child = tmp.path().join("child");
        std::fs::write(&child, b"tool").unwrap();
        let before = security_descriptor(&child);
        let sid = create_or_reuse_appcontainer_sid("LpmExistingToolAccessTest").unwrap();
        // Already readable: nothing to grant, and nothing to report.
        assert_eq!(
            grant_dacl_ace_to_tree(tmp.path(), None, sid.0, mask, false).unwrap(),
            None
        );
        let after = security_descriptor(&child);
        assert_eq!(before, after);
    }

    /// Whether `path`'s DACL is protected from its parent's entries, and
    /// whether Windows keeps its inherited entries in step with them.
    fn inheritance_of(path: &Path) -> (bool, bool) {
        let descriptor = security_descriptor(path);
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: the descriptor is live and both outputs are correctly typed.
        assert_ne!(
            unsafe {
                GetSecurityDescriptorControl(
                    descriptor.as_ptr().cast_mut().cast(),
                    &mut control,
                    &mut revision,
                )
            },
            0
        );
        (
            control & SE_DACL_PROTECTED != 0,
            control & SE_DACL_AUTO_INHERITED != 0,
        )
    }

    #[test]
    fn a_change_leaves_a_descriptor_windows_wrote_with_its_inheritance_and_entries() {
        let sid = create_or_reuse_appcontainer_sid("LpmDescriptorKeptTest").unwrap();
        for protection in ["D:AI", "D:PAI"] {
            let tmp = tempfile::tempdir().unwrap();
            let directory = tmp.path().join("directory");
            std::fs::create_dir(&directory).unwrap();
            let file = directory.join(".env");
            std::fs::write(&file, "private content").unwrap();
            set_test_dacl(&directory, &format!("{protection}(A;OICI;FA;;;WD)"));
            set_test_dacl(&file, &format!("{protection}(A;;FA;;;WD)"));
            let written = (protection == "D:PAI", true);
            assert_eq!(inheritance_of(&directory), written, "{protection}");
            assert_eq!(inheritance_of(&file), written, "{protection}");
            let entries = (aces(&directory), aces(&file));

            setup::update_ace(&directory, sid.0, Some((FILE_GENERIC_READ, 0))).unwrap();
            assert_eq!(inheritance_of(&directory), written, "{protection}: a grant");
            assert_ne!(aces(&directory), entries.0);
            setup::update_ace(&directory, sid.0, None).unwrap();
            assert_eq!(
                inheritance_of(&directory),
                written,
                "{protection}: its removal"
            );

            setup::deny_appcontainer_read(&file, sid.0).unwrap();
            assert_eq!(inheritance_of(&file), written, "{protection}: a denial");
            assert!(denies(&file, sid.0));
            setup::remove_appcontainer_read_deny(&file, sid.0).unwrap();
            assert_eq!(inheritance_of(&file), written, "{protection}: its removal");

            assert_eq!((aces(&directory), aces(&file)), entries, "{protection}");
        }
    }

    /// Replaces `path`'s DACL with `sddl`'s, as Windows' own tools write
    /// one: protected from the parent's entries when `sddl` says `P`, and
    /// with the parent's inheritable entries added when it doesn't.
    fn set_test_dacl(path: &Path, sddl: &str) {
        let protection = if sddl.starts_with("D:P") {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        let wide_sddl = str_to_wide_with_nul(sddl);
        let mut descriptor = ptr::null_mut();
        let mut dacl = ptr::null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        // SAFETY: the trusted SDDL and initialized out parameters live through each call.
        unsafe {
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide_sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    ptr::null_mut(),
                ),
                0
            );
            let _descriptor = LocalAllocGuard(descriptor as *mut _);
            assert_ne!(
                GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted),
                0
            );
            assert_ne!(present, 0);
            assert_eq!(
                SetNamedSecurityInfoW(
                    to_wide_with_nul(path.as_os_str()).as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | protection,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    dacl,
                    ptr::null(),
                ),
                ERROR_SUCCESS
            );
        }
    }

    #[test]
    fn best_effort_dacl_recognizes_split_generic_application_package_access() {
        let tmp = tempfile::tempdir().unwrap();
        set_test_dacl(
            tmp.path(),
            "D:P(A;OICI;FA;;;OW)(A;;0x1200a9;;;AC)(A;OICIIO;GXGR;;;AC)",
        );
        let mask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        assert!(has_inheritable_appcontainer_access(tmp.path(), mask));
        assert!(!has_inheritable_appcontainer_access(
            tmp.path(),
            mask | FILE_GENERIC_WRITE
        ));
        let child = tmp.path().join("tool.txt");
        std::fs::write(&child, b"tool").unwrap();
        let before = security_descriptor(&child);
        let sid = create_or_reuse_appcontainer_sid("LpmSplitToolAccessTest").unwrap();
        // Already readable: nothing to grant, and nothing to report.
        assert_eq!(
            grant_dacl_ace_to_tree(tmp.path(), None, sid.0, mask, false).unwrap(),
            None
        );
        let after = security_descriptor(&child);
        assert_eq!(before, after);
    }

    #[test]
    fn best_effort_dacl_requires_propagating_access_without_denials() {
        let tmp = tempfile::tempdir().unwrap();
        for sddl in [
            "D:P(A;OICI;FA;;;OW)(A;;0x1200a9;;;AC)",
            "D:P(A;OICI;FA;;;OW)(A;OICIIO;GXGR;;;AC)",
            "D:P(A;OICI;FA;;;OW)(A;;0x1200a9;;;AC)(A;OICIIONP;GXGR;;;AC)",
            "D:P(D;;GW;;;AC)(A;OICI;FA;;;OW)(A;OICI;GXGR;;;AC)",
        ] {
            set_test_dacl(tmp.path(), sddl);
            assert!(
                !has_inheritable_appcontainer_access(
                    tmp.path(),
                    FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
                ),
                "{sddl}"
            );
        }
    }

    #[test]
    fn dacl_grant_succeeds_while_a_directory_handle_denies_delete_sharing() {
        use std::os::windows::fs::OpenOptionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let _reader = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(tmp.path())
            .unwrap();
        let sid = create_or_reuse_appcontainer_sid("LpmHeldDirectoryGrantTest").unwrap();
        grant_dacl_ace_to_tree(tmp.path(), None, sid.0, FILE_GENERIC_READ, true).unwrap();
    }

    #[test]
    fn per_entry_dacl_grant_does_not_rescan_existing_descendants() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let child = tmp.path().join("child.txt");
        std::fs::write(&child, b"content").unwrap();
        let before = security_descriptor(&child);
        let sid = create_or_reuse_appcontainer_sid("LpmSingleEntryGrantTest").unwrap();
        setup::update_ace(
            tmp.path(),
            sid.0,
            Some((
                FILE_GENERIC_READ,
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            )),
        )
        .unwrap();
        let after = security_descriptor(&child);
        assert_eq!(before, after);
        grant_dacl_ace_to_tree(tmp.path(), None, sid.0, FILE_GENERIC_READ, true).unwrap();
        let walked = security_descriptor(&child);
        assert_ne!(before, walked);
    }

    #[test]
    fn grant_dacl_ace_to_tree_succeeds_on_regular_dir() {
        // Create a temp directory + a child file, then verify the
        // DACL grant operation succeeds. The post-condition check
        // (DACL actually contains an ACE for our SID) is left to
        // the helper integration tests since GetExplicitEntriesFromAclW
        // adds a lot of FFI surface for one verification.
        let tmp = tempfile::tempdir().expect("tempdir");
        let child = tmp.path().join("file.txt");
        std::fs::write(&child, b"x").expect("write child file");
        let sid = create_or_reuse_appcontainer_sid("LpmHelperRegularDirTest").expect("derive SID");
        grant_dacl_ace_to_tree(
            tmp.path(),
            None,
            sid.0,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            /* strict_root */ true,
        )
        .expect("grant on regular dir must succeed");
    }

    #[test]
    fn grant_dacl_ace_to_tree_distinguishes_strict_from_best_effort_on_root_failure() {
        let tmp = tempfile::tempdir().unwrap();
        set_test_dacl(tmp.path(), "D:P(D;;RCWD;;;WD)(A;OICI;FA;;;OW)");
        without_privileges(|| {
            let sid = create_or_reuse_appcontainer_sid("LpmDeniedDaclTest").unwrap();
            let strict = grant_dacl_ace_to_tree(tmp.path(), None, sid.0, FILE_GENERIC_READ, true);
            assert!(
                matches!(
                    strict,
                    Err(AppContainerError::ReadDacl { .. })
                        | Err(AppContainerError::WriteDacl { .. })
                ),
                "{strict:?}"
            );
            let best_effort =
                grant_dacl_ace_to_tree(tmp.path(), None, sid.0, FILE_GENERIC_READ, false).unwrap();
            assert_eq!(
                best_effort.as_deref(),
                Some("this user can't change its permissions")
            );
        });
    }

    #[test]
    fn a_failed_script_is_told_which_path_directories_its_sandbox_could_not_read() {
        assert_eq!(unreadable_tools_report(&[]), "");
        let report = unreadable_tools_report(&[
            (
                PathBuf::from(r"C:\Program Files\nodejs"),
                "this user can't change its permissions".to_owned(),
            ),
            (
                PathBuf::from(r"C:\Program Files\GitHub CLI"),
                "this user can't change its permissions".to_owned(),
            ),
        ]);
        for directory in [r"C:\Program Files\nodejs", r"C:\Program Files\GitHub CLI"] {
            assert!(
                report.contains(&format!(
                    "  {directory}: this user can't change its permissions"
                )),
                "{report}"
            );
        }
        assert!(
            report.contains("lpm doctor sandbox-setup --tool-dir <directory>"),
            "{report}"
        );
    }

    #[test]
    fn only_a_name_surrogate_reparse_tag_is_a_link() {
        // Symbolic links and junctions (mount points) lead to other names.
        for link in [0xA000_000C, 0xA000_0003] {
            assert!(is_name_surrogate_tag(link), "{link:#x}");
        }
        // A cloud file's placeholder, a deduplicated file, an app
        // execution alias and a third party's tag hold their own data.
        for entry in [0x9000_301A, 0x8000_0013, 0x8000_001B, 0x0000_7A01] {
            assert!(!is_name_surrogate_tag(entry), "{entry:#x}");
        }
    }

    /// Makes `file` a reparse point of a tag no filter handles that isn't
    /// a name surrogate, as a cloud placeholder's isn't. `false` where the
    /// system doesn't allow it.
    fn make_placeholder(file: &Path) -> bool {
        const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
        const THIRD_PARTY_TAG: u32 = 0x0000_7A01;
        let mut data = Vec::new();
        data.extend_from_slice(&THIRD_PARTY_TAG.to_le_bytes());
        data.extend_from_slice(&4u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&[0x5A; 16]);
        data.extend_from_slice(&[1, 2, 3, 4]);
        let wide = to_wide_with_nul(file.as_os_str());
        // SAFETY: the path is terminated and no handle is inherited.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES
                    | windows_sys::Win32::Storage::FileSystem::FILE_WRITE_DATA,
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
        // SAFETY: the buffer and the output count live through the call.
        unsafe {
            windows_sys::Win32::System::IO::DeviceIoControl(
                handle.as_raw(),
                FSCTL_SET_REPARSE_POINT,
                data.as_ptr().cast(),
                data.len() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            ) != 0
        }
    }

    #[test]
    fn a_reparse_point_that_is_not_a_link_is_granted_as_the_entry_it_is() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let placeholder = tmp.path().join("placeholder.js");
        std::fs::write(&placeholder, "module.exports = 1;").unwrap();
        if !make_placeholder(&placeholder) {
            eprintln!("skipping: this system doesn't set third-party reparse points");
            return;
        }
        assert!(!is_link(&std::fs::symlink_metadata(&placeholder).unwrap()));
        let sid = create_or_reuse_appcontainer_sid("LpmHelperPlaceholderTest").expect("derive SID");

        // The grant opens the root as itself, and only a link is refused.
        let granted = grant_dacl_ace_to_tree(
            &placeholder,
            None,
            sid.0,
            FILE_GENERIC_READ,
            /* strict_root */ true,
        );

        assert!(matches!(granted, Ok(None)), "{granted:?}");
    }

    #[test]
    fn a_tree_grant_lets_a_link_inside_be_resolved_without_granting_what_it_leads_to() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = tmp.path().join("tree");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(tree.join("node_modules")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let link = tree.join("node_modules").join("dependency");
        make_junction(&link, &outside);
        let outside_before = security_descriptor(&outside);
        let sid = create_or_reuse_appcontainer_sid("LpmHelperLinkInTreeTest").unwrap();

        grant_dacl_ace_to_tree(
            &tree,
            None,
            sid.0,
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            true,
        )
        .unwrap();

        assert!(
            setup::link_grants(&link, sid.0, setup::LINK_ACCESS),
            "Node stats a link and reads where it leads before it reads through it"
        );
        assert_eq!(
            security_descriptor(&outside),
            outside_before,
            "the grant stops at the link"
        );
    }

    /// Reparse-point roots must honor `strict_root` too: a junction
    /// in a spec-derived (strict) allow-set entry is a config bug
    /// and must surface as `Err(ReparsePointRoot)`. A junction in
    /// a PATH-derived best-effort entry — `winget` shims,
    /// per-user OneDrive redirections, virtual-store links — is
    /// common on real Windows and must warn-and-continue, matching
    /// the rest of the best-effort lane.
    #[test]
    fn grant_dacl_ace_to_tree_reparse_point_honors_strict_root() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real_dir = tmp.path().join("real");
        let junction = tmp.path().join("junction");
        std::fs::create_dir(&real_dir).expect("create real dir");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &real_dir.to_string_lossy(),
            ])
            .status();
        let Ok(s) = status else {
            eprintln!("skipping: mklink /J unavailable in this environment");
            return;
        };
        if !s.success() {
            eprintln!("skipping: mklink /J failed (junction creation unsupported here)");
            return;
        }

        let sid = create_or_reuse_appcontainer_sid("LpmHelperReparseTest").expect("derive SID");

        // Strict: refuse with named error.
        let strict_result = grant_dacl_ace_to_tree(
            &junction,
            None,
            sid.0,
            FILE_GENERIC_READ,
            /* strict_root */ true,
        );
        assert!(
            matches!(
                strict_result,
                Err(AppContainerError::ReparsePointRoot { .. })
            ),
            "strict_root=true must refuse a reparse-point root; got {strict_result:?}",
        );

        // Best-effort: skip + continue. Pre-patch the reparse-point branch
        // returned Err before the strict_root check fired, so a PATH-derived
        // best-effort dir that happened to be a junction (common on Windows)
        // hard-aborted the entire spawn. A skipped link isn't reported:
        // another PATH entry may make it readable.
        let best_effort_result = grant_dacl_ace_to_tree(
            &junction,
            None,
            sid.0,
            FILE_GENERIC_READ,
            /* strict_root */ false,
        );
        assert!(
            matches!(best_effort_result, Ok(None)),
            "strict_root=false must downgrade reparse-point refusal to a silent skip; got {best_effort_result:?}",
        );
    }
}
