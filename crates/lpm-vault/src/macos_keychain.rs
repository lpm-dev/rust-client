use core_foundation::base::{CFType, CFTypeRef, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::{CFString, CFStringRef};
use security_framework::access_control::SecAccessControl;
use security_framework_sys::access_control::kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
use security_framework_sys::item::{
    kSecAttrAccessGroup, kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
    kSecClassGenericPassword, kSecMatchLimit, kSecMatchLimitAll, kSecReturnAttributes,
    kSecReturnData, kSecUseAuthenticationContext, kSecUseDataProtectionKeychain, kSecValueData,
};
use security_framework_sys::keychain_item::{
    SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate,
};

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecAttrAccessible: CFStringRef;
    static kSecAttrAccessControl: CFStringRef;
    static kSecAttrGeneric: CFStringRef;
    static kSecUseOperationPrompt: CFStringRef;
}

thread_local! {
    /// What the running command reads for, when it's more than one item:
    /// local history reads the values first, and only one prompt shows.
    static PURPOSE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

/// The folder a command reads a vault for, and the project name the vault's
/// own records give, so an approval prompt names both rather than an ID.
struct Requester {
    vault_id: String,
    folder: std::path::PathBuf,
    project_name: Option<String>,
}

thread_local! {
    static REQUESTER: std::cell::RefCell<Option<Requester>> = const { std::cell::RefCell::new(None) };
    /// The account a transaction's staged item stands for, which approval
    /// prompts name while the staged item is written and read back.
    static STAGED_FOR: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Run `run` with approval prompts naming `target`, the account a staged
/// item stands for, in place of the staging account they read.
pub(crate) fn prompting_as<T>(target: &str, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<String>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            STAGED_FOR.with_borrow_mut(|staged| *staged = previous);
        }
    }
    let _restore = Restore(STAGED_FOR.with_borrow_mut(|staged| staged.replace(target.to_owned())));
    run()
}

/// Name `folder`, which may use the vault `vault_id`, in the approval
/// prompts for the vault's items. `project_name` runs only when the vault or
/// the folder differs from the last one noted.
pub(crate) fn note_requester(
    vault_id: &str,
    folder: &std::path::Path,
    project_name: impl FnOnce() -> Option<String>,
) {
    let noted = REQUESTER.with_borrow(|requester| {
        requester
            .as_ref()
            .is_some_and(|requester| requester.vault_id == vault_id && requester.folder == folder)
    });
    if noted {
        return;
    }
    // Read outside the borrow: reading the project record builds prompts too.
    let project_name = project_name().filter(|name| !name.is_empty());
    REQUESTER.set(Some(Requester {
        vault_id: vault_id.to_owned(),
        folder: folder.to_path_buf(),
        project_name,
    }));
}

const PROMPT_NAME_CHARS: usize = 64;

/// How the prompt names the project: its recorded name, quoted and cut
/// short, or its vault ID.
fn prompt_project(vault_id: &str, project_name: Option<&str>) -> String {
    let Some(name) = project_name else {
        return vault_id.to_owned();
    };
    let quoted = match name.char_indices().nth(PROMPT_NAME_CHARS) {
        Some((end, _)) => format!("{:?}", format!("{}…", &name[..end])),
        None => format!("{name:?}"),
    };
    lpm_common::sanitize_terminal_inline(&quoted).into_owned()
}

const PROMPT_FOLDER_CHARS: usize = 72;

/// The folder as the prompt names it: quoted, with the home folder as `~`,
/// and a long path cut short in the middle, where it says least.
fn prompt_folder(folder: &std::path::Path) -> String {
    let shown = dirs::home_dir()
        .and_then(|home| folder.strip_prefix(home).ok())
        .map_or_else(
            || folder.display().to_string(),
            |relative| {
                std::path::Path::new("~")
                    .join(relative)
                    .display()
                    .to_string()
            },
        );
    let length = shown.chars().count();
    let shown = if length > PROMPT_FOLDER_CHARS {
        let head = PROMPT_FOLDER_CHARS / 3;
        let tail = PROMPT_FOLDER_CHARS - head - 1;
        let start: String = shown.chars().take(head).collect();
        let end: String = shown.chars().skip(length - tail).collect();
        format!("{start}…{end}")
    } else {
        shown
    };
    lpm_common::sanitize_terminal_inline(&format!("{shown:?}")).into_owned()
}

/// Run `run` with every approval prompt saying it's for the project's
/// local history, as a history command's one prompt must.
pub(crate) fn prompting_for_local_history<T>(run: impl FnOnce() -> T) -> T {
    prompting_for("local history", run)
}

/// Run `run` with every approval prompt saying it's for the project's
/// personal overrides, as an overrides command's one prompt must.
pub(crate) fn prompting_for_personal_overrides<T>(run: impl FnOnce() -> T) -> T {
    prompting_for("personal overrides", run)
}

fn prompting_for<T>(purpose: &'static str, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<&'static str>);
    impl Drop for Restore {
        fn drop(&mut self) {
            PURPOSE.set(self.0);
        }
    }
    let _restore = Restore(PURPOSE.replace(Some(purpose)));
    run()
}

/// What an approval names for reading `account`, or for the account a
/// staged item stands for: the project's recorded name and the folder asking
/// when a link check noted them, else its vault ID; a companion record also
/// by what it holds, and either by what the running command reads for when
/// it says.
struct PromptSubject {
    project: String,
    holds: Option<&'static str>,
    folder: Option<String>,
}

impl PromptSubject {
    fn of(account: &str) -> Self {
        use crate::companion::account::CompanionAccount;
        let staged_for = STAGED_FOR.with_borrow(Clone::clone);
        let account = staged_for.as_deref().unwrap_or(account);
        let history = lpm_env_companion::append_log::HISTORY;
        let record = CompanionAccount::parse(account);
        let vault_id = record.as_ref().map_or(account, CompanionAccount::vault_id);
        let holds = PURPOSE.get().or_else(|| match record.as_ref()?.kind() {
            Some(crate::companion::overrides::OVERRIDES_KIND) => Some("personal overrides"),
            Some(kind) if kind == history.kind || kind == history.head_kind => {
                Some("local history")
            }
            _ => Some("newer data"),
        });
        let (project, folder) = REQUESTER.with_borrow(|requester| match requester {
            Some(requester) if requester.vault_id == vault_id => (
                prompt_project(vault_id, requester.project_name.as_deref()),
                Some(prompt_folder(&requester.folder)),
            ),
            _ => (vault_id.to_owned(), None),
        });
        Self {
            project,
            holds,
            folder,
        }
    }

    fn access(&self) -> String {
        match self.holds {
            Some(holds) => format!("access env project {}'s {holds}", self.project),
            None => format!("access env project {}", self.project),
        }
    }
}

/// The Keychain's own prompt for reading `account`, which macOS shows only
/// if the run's approved context doesn't cover the item.
pub(crate) fn operation_prompt(account: &str) -> String {
    let subject = PromptSubject::of(account);
    let requester = subject
        .folder
        .as_ref()
        .map(|folder| format!(" in {folder}"))
        .unwrap_or_default();
    format!("Allow LPM CLI{requester} to {}", subject.access())
}

/// What the run's one approval says it's for, reading `account` first.
/// macOS shows it after "LPM CLI is trying to".
fn approval_reason(account: &str) -> String {
    let subject = PromptSubject::of(account);
    match &subject.folder {
        Some(folder) => format!("{} in {folder}", subject.access()),
        None => subject.access(),
    }
}

/// What the run's one approval says it's for when a listing of every item
/// is the first call to need it: the project a link check noted the
/// command reads for, else LPM's env values.
fn listing_approval_reason() -> String {
    REQUESTER
        .with_borrow(|requester| requester.as_ref().map(|noted| noted.vault_id.clone()))
        .map_or_else(
            || AUTHENTICATION_REASON.to_owned(),
            |vault_id| approval_reason(&vault_id),
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CliAccess {
    Automatic,
    RequireApproval,
}

/// The CLI approval an item's attributes claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaimedAccess {
    Automatic,
    RequireApproval,
    /// A marker other than the approval marker, or the approval marker
    /// without an access control.
    Contradictory,
}

const APPROVAL_MARKER: &[u8] = b"lpm-cli-access:require-approval:v1";

thread_local! {
    // Keep native approval within this CLI invocation; never persist or export it.
    static AUTHENTICATION_CONTEXT: std::cell::RefCell<
        Option<objc2::rc::Retained<objc2_local_authentication::LAContext>>,
    > = const { std::cell::RefCell::new(None) };
    /// Whether the person approved the invocation's context.
    static RUN_APPROVED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    /// How each Keychain call through the run's approval ran.
    static RAN_THROUGH_APPROVAL: std::cell::RefCell<Vec<Ui>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// What the invocation's one context gives as its reason when the Keychain
/// call that raises a prompt gives none of its own. Without one, macOS asks
/// only to "continue with LPM CLI".
const AUTHENTICATION_REASON: &str = "access LPM env values";

#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {
    static LAErrorDomain: *const std::ffi::c_void;
}

/// Forces `LocalAuthentication.framework` to initialize before `objc2` looks up
/// `LAContext` via `objc_getClass`, which does not trigger `-delay_framework`.
#[inline(never)]
fn ensure_local_authentication_loaded() {
    // SAFETY: `LAErrorDomain` is an immortal framework global; a volatile read
    // forces dyld's delay-init helper to run before `objc_getClass` and
    // prevents the optimizer from reordering the lookup ahead of it.
    let _ = unsafe { std::ptr::read_volatile(&raw const LAErrorDomain) };
}

/// The invocation's one context. macOS shows its reason only when the
/// Keychain call gives no prompt of its own.
fn shared_authentication_context() -> objc2::rc::Retained<objc2_local_authentication::LAContext> {
    AUTHENTICATION_CONTEXT.with_borrow_mut(|stored| {
        stored
            .get_or_insert_with(|| {
                ensure_local_authentication_loaded();
                // SAFETY: creating an LAContext has no preconditions.
                let context = unsafe { objc2_local_authentication::LAContext::new() };
                let reason = objc2_foundation::NSString::from_str(AUTHENTICATION_REASON);
                // SAFETY: the context copies the string, which outlives the call.
                unsafe { context.setLocalizedReason(&reason) };
                context
            })
            .clone()
    })
}

fn authentication_context() -> CFType {
    let context = shared_authentication_context();
    let pointer = objc2::rc::Retained::as_ptr(&context).cast::<std::ffi::c_void>();
    // SAFETY: get-rule retains the context, so the CFType outlives `context`.
    unsafe { CFType::wrap_under_get_rule(pointer) }
}

/// How a Keychain call that may meet an item demanding the person's approval
/// runs: without authentication UI, or with the run's context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ui {
    Never,
    Approved,
}

/// Runs `call`, which may meet an item that demands the person's approval.
/// Until the run is approved, `call` runs without authentication UI, so an
/// item that needs none never asks. The first one that does approves the
/// run's context once, and `call` runs again with it, as every later call
/// does, so no later call asks.
fn approving_once<T>(
    approved: bool,
    approve: impl FnOnce() -> Result<(), KeychainStorageError>,
    mut call: impl FnMut(Ui) -> Result<T, KeychainStorageError>,
) -> Result<T, KeychainStorageError> {
    if approved {
        return call(Ui::Approved);
    }
    match call(Ui::Never) {
        Err(KeychainStorageError::InteractionNotAllowed) => {
            approve()?;
            call(Ui::Approved)
        }
        result => result,
    }
}

/// [`run_approving`] for a Keychain call on `account`, whose approval names
/// what reading it is for.
fn with_run_approval<T>(
    account: &str,
    call: impl FnMut(CFType) -> Result<T, KeychainStorageError>,
) -> Result<T, KeychainStorageError> {
    run_approving(|| approval_reason(account), call)
}

fn map_broker_access(access: crate::broker::KeychainAccessClass) -> ClaimedAccess {
    match access {
        crate::broker::KeychainAccessClass::Automatic => ClaimedAccess::Automatic,
        crate::broker::KeychainAccessClass::RequireApproval => ClaimedAccess::RequireApproval,
        crate::broker::KeychainAccessClass::Contradictory => ClaimedAccess::Contradictory,
    }
}

fn note_broker_account_projection(
    account: &str,
    projected: bool,
    cross_class_tainted_keys: Vec<(String, String)>,
) {
    enum Target {
        Values,
        Overrides,
        Other,
    }
    let target = crate::broker::with_current_operation_scope(|s| {
        if s.vault_id == account {
            Target::Values
        } else if matches!(
            crate::companion::account::CompanionAccount::parse(account),
            Some(crate::companion::account::CompanionAccount::Record { kind, vault_id, .. })
                if vault_id == s.vault_id && kind == crate::companion::overrides::OVERRIDES_KIND
        ) {
            Target::Overrides
        } else {
            Target::Other
        }
    })
    .unwrap_or(Target::Other);
    match target {
        Target::Values => {
            crate::broker::note_current_scope_values_projection(
                projected,
                cross_class_tainted_keys,
            );
        }
        Target::Overrides => {
            crate::broker::note_current_scope_overrides_projection(
                projected,
                cross_class_tainted_keys,
            );
        }
        Target::Other => {}
    }
}

/// [`approving_once`] for a Keychain call, given the context to pass.
/// `reason` says what the run's approval is for, if the call is the first
/// to need it. Releases `.vault-keychain.lock` around the blocking prompt.
fn run_approving<T>(
    reason: impl FnOnce() -> String,
    mut call: impl FnMut(CFType) -> Result<T, KeychainStorageError>,
) -> Result<T, KeychainStorageError> {
    approving_once(
        RUN_APPROVED.get(),
        || {
            let reason_text = reason();
            crate::storage_transaction::with_vault_lock_released(|| approve_run(&reason_text))
                .map_err(KeychainStorageError::Lock)??;
            RUN_APPROVED.set(true);
            Ok(())
        },
        |ui| {
            #[cfg(test)]
            RAN_THROUGH_APPROVAL.with_borrow_mut(|ran| ran.push(ui));
            call(match ui {
                Ui::Never => non_interactive_context(),
                Ui::Approved => authentication_context(),
            })
        },
    )
}

/// Like [`run_approving`], forwarding a typed Keychain operation to LPM Vault
/// Agent when the initial non-interactive Keychain call returns
/// `InteractionNotAllowed` and an explicit [`crate::broker::OperationScope`] is
/// active. Falls back to direct once-per-process approval (releasing
/// `.vault-keychain.lock`) when the Agent is off or unavailable.
fn run_approving_or_forward<T>(
    reason: impl FnOnce() -> String,
    build_op: impl FnOnce(crate::broker::EnvironmentScope) -> crate::broker::TypedKeychainOp,
    map_result: impl FnOnce(crate::broker::TypedKeychainResult) -> Result<T, crate::broker::BrokerError>,
    mut call: impl FnMut(CFType) -> Result<T, KeychainStorageError>,
) -> Result<T, KeychainStorageError> {
    if RUN_APPROVED.get() {
        #[cfg(test)]
        RAN_THROUGH_APPROVAL.with_borrow_mut(|ran| ran.push(Ui::Approved));
        return call(authentication_context());
    }
    #[cfg(test)]
    RAN_THROUGH_APPROVAL.with_borrow_mut(|ran| ran.push(Ui::Never));
    match call(non_interactive_context()) {
        Err(KeychainStorageError::InteractionNotAllowed) => {
            if let Some(environments) =
                crate::broker::with_current_operation_scope(|scope| scope.environments.clone())
            {
                let op = build_op(environments);
                match crate::broker::try_forward_typed_op(
                    op,
                    crate::broker::RequestMode::Normal,
                    map_result,
                ) {
                    crate::broker::ForwardOutcome::Served(value) => return Ok(value),
                    crate::broker::ForwardOutcome::TerminalError(err) => {
                        return Err(KeychainStorageError::Broker(
                            crate::broker::format_env_broker_error(&err),
                        ));
                    }
                    crate::broker::ForwardOutcome::LockError(err) => {
                        return Err(KeychainStorageError::Lock(err));
                    }
                    crate::broker::ForwardOutcome::FallbackDirect => {}
                }
            }
            let reason_text = reason();
            crate::storage_transaction::with_vault_lock_released(|| approve_run(&reason_text))
                .map_err(KeychainStorageError::Lock)??;
            RUN_APPROVED.set(true);
            #[cfg(test)]
            RAN_THROUGH_APPROVAL.with_borrow_mut(|ran| ran.push(Ui::Approved));
            call(authentication_context())
        }
        other => other,
    }
}

/// Asks the person to approve the invocation's context, saying `reason`.
fn approve_run(reason: &str) -> Result<(), KeychainStorageError> {
    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_foundation::{NSError, NSString};

    let context = shared_authentication_context();
    let reason = NSString::from_str(reason);
    let (sender, receiver) = std::sync::mpsc::channel();
    let reply: RcBlock<dyn Fn(Bool, *mut NSError)> =
        RcBlock::new(move |approved: Bool, error: *mut NSError| {
            let refused = (!approved.as_bool()).then(|| {
                // SAFETY: LocalAuthentication passes a live error, or null,
                // for the duration of the reply.
                unsafe { error.as_ref() }.map_or(0, |error| error.code())
            });
            let _ = sender.send(refused);
        });
    // SAFETY: the reason is non-empty, and the context and the heap-backed
    // reply stay alive until the reply is received.
    unsafe {
        context.evaluatePolicy_localizedReason_reply(
            objc2_local_authentication::LAPolicy::DeviceOwnerAuthentication,
            &reason,
            &reply,
        );
    }
    match receiver.recv() {
        Ok(None) => Ok(()),
        Ok(Some(code)) => Err(authentication_error(code)),
        Err(_) => Err(KeychainStorageError::ApprovalFailed),
    }
}

/// What a LocalAuthentication error means for the run's approval.
fn authentication_error(code: isize) -> KeychainStorageError {
    use objc2_local_authentication::LAError;
    match LAError(code) {
        LAError::UserCancel | LAError::SystemCancel | LAError::AppCancel => {
            KeychainStorageError::ApprovalCancelled
        }
        LAError::AuthenticationFailed => KeychainStorageError::ApprovalFailed,
        LAError::NotInteractive => KeychainStorageError::InteractionNotAllowed,
        LAError(code) => KeychainStorageError::Security {
            operation: "env approval",
            code: i32::try_from(code).unwrap_or(i32::MIN),
        },
    }
}

/// A context that never shows authentication UI and never reuses an earlier
/// authentication, so a read through it shows whether an item demands user
/// presence. It's never installed as the thread's context.
fn non_interactive_context() -> CFType {
    ensure_local_authentication_loaded();
    // SAFETY: `wrap_under_get_rule` retains the LAContext before its owning reference is released.
    let context = unsafe { objc2_local_authentication::LAContext::new() };
    unsafe {
        context.setInteractionNotAllowed(true);
        context.setTouchIDAuthenticationAllowableReuseDuration(0.0);
    }
    let pointer = std::ptr::from_ref(&*context).cast::<std::ffi::c_void>();
    unsafe { CFType::wrap_under_get_rule(pointer) }
}

/// What reading an item without authentication UI showed about its access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    /// The item read without user presence.
    Automatic,
    /// The item demanded user presence while an open item in the same
    /// Keychain read.
    Protected,
    Absent,
    /// The Keychain may be unavailable, such as while the Mac is locked, so
    /// nothing about the item's access can be concluded.
    Inconclusive,
}

pub(crate) const SHARED_ACCESS_GROUP: &str = "823S8YKMRW.dev.lpm.vault.shared";

const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;

#[derive(Debug, thiserror::Error)]
enum KeychainStorageError {
    #[error("{0}")]
    Broker(String),
    #[error("{0}")]
    Lock(String),
    #[error(
        "this LPM binary is not signed for the shared macOS Keychain access group; install an official signed build or use scripts/build-signed-macos.sh"
    )]
    MissingEntitlement,
    #[error(
        "the macOS Data Protection Keychain is locked or native env approval is unavailable in this session; retry from an unlocked interactive macOS graphical login (over SSH or headless CI, `security unlock-keychain` only unlocks the legacy login keychain and does not unlock the Data Protection Keychain — use `LPM_TOKEN` for registry auth or headless Linux `key-storage = \"file\"`)"
    )]
    InteractionNotAllowed,
    #[error(
        "LPM's lifecycle-script sandbox closes the macOS Keychain, so env values can't be read or changed from a package's install script"
    )]
    LifecycleSandboxDenied,
    #[error(
        "a sandbox around this process closes the macOS Keychain (OSStatus {code}), so env values can't be read or changed here; run lpm outside it"
    )]
    OtherSandboxDenied { code: i32 },
    #[error("env access approval was cancelled; no secrets were released")]
    ApprovalCancelled,
    #[error("env access approval failed; no secrets were released")]
    ApprovalFailed,
    #[error("macOS Keychain {operation} failed (OSStatus {code})")]
    Security { operation: &'static str, code: i32 },
    #[error("macOS Keychain value is not valid UTF-8")]
    InvalidUtf8,
    #[error("macOS Keychain item already exists")]
    DuplicateItem,
    #[error("macOS Keychain verification failed")]
    VerificationFailed,
}

/// Result of reading a single Keychain item together with its claimed access.
pub(crate) type KeychainItemWithAccess = Option<(zeroize::Zeroizing<Vec<u8>>, ClaimedAccess)>;

struct SecurityFrameworkBackend;

/// What a read without authentication UI showed about an item's access,
/// asking `keychain_is_available` only when the read wasn't allowed, to tell
/// a protected item from a locked Keychain.
fn probe_outcome(
    read: Result<Option<Vec<u8>>, KeychainStorageError>,
    keychain_is_available: impl FnOnce() -> bool,
) -> ProbeOutcome {
    match read {
        Ok(Some(bytes)) => {
            drop(zeroize::Zeroizing::new(bytes));
            ProbeOutcome::Automatic
        }
        Ok(None) => ProbeOutcome::Absent,
        Err(KeychainStorageError::InteractionNotAllowed) => {
            if keychain_is_available() {
                ProbeOutcome::Protected
            } else {
                ProbeOutcome::Inconclusive
            }
        }
        Err(_) => ProbeOutcome::Inconclusive,
    }
}

pub(crate) fn with_keychain_transaction<T>(
    operation: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    crate::storage_transaction::with_vault_transaction(|_| operation())
}

impl SecurityFrameworkBackend {
    fn map_status(operation: &'static str, code: i32) -> KeychainStorageError {
        Self::map_status_in(
            operation,
            code,
            lpm_common::platform::macos_keychain_denial(),
        )
    }

    /// Every Keychain call fails once a sandbox denies its services, so the
    /// sandbox outranks whatever status the failure carries.
    fn map_status_in(
        operation: &'static str,
        code: i32,
        denial: Option<lpm_common::platform::MacosKeychainDenial>,
    ) -> KeychainStorageError {
        use lpm_common::platform::MacosKeychainDenial;
        match denial {
            Some(MacosKeychainDenial::LifecycleSandbox) => {
                return KeychainStorageError::LifecycleSandboxDenied;
            }
            Some(MacosKeychainDenial::OtherSandbox) => {
                return KeychainStorageError::OtherSandboxDenied { code };
            }
            None => {}
        }
        match code {
            -128 => KeychainStorageError::ApprovalCancelled,
            -25293 => KeychainStorageError::ApprovalFailed,
            ERR_SEC_NOT_AVAILABLE if lpm_broker_client::is_codex_seatbelt_sandbox() => {
                KeychainStorageError::Broker(crate::broker::format_env_broker_error(
                    &crate::broker::BrokerError::new(
                        crate::broker::BrokerErrorCode::SandboxDetected,
                        lpm_broker_client::sandbox_detected_message(),
                    ),
                ))
            }
            ERR_SEC_MISSING_ENTITLEMENT => KeychainStorageError::MissingEntitlement,
            ERR_SEC_INTERACTION_NOT_ALLOWED => KeychainStorageError::InteractionNotAllowed,
            code => KeychainStorageError::Security { operation, code },
        }
    }

    fn map_error(
        operation: &'static str,
        error: security_framework::base::Error,
    ) -> KeychainStorageError {
        Self::map_status(operation, error.code())
    }

    fn identity_pairs(service: &str, account: &str) -> Vec<(CFString, CFType)> {
        vec![
            (
                unsafe { CFString::wrap_under_get_rule(kSecClass) },
                unsafe { CFString::wrap_under_get_rule(kSecClassGenericPassword) }.into_CFType(),
            ),
            (
                unsafe { CFString::wrap_under_get_rule(kSecAttrService) },
                CFString::from(service).into_CFType(),
            ),
            (
                unsafe { CFString::wrap_under_get_rule(kSecAttrAccount) },
                CFString::from(account).into_CFType(),
            ),
            (
                unsafe { CFString::wrap_under_get_rule(kSecAttrAccessGroup) },
                CFString::from(SHARED_ACCESS_GROUP).into_CFType(),
            ),
            (
                unsafe { CFString::wrap_under_get_rule(kSecAttrSynchronizable) },
                CFBoolean::from(false).into_CFType(),
            ),
            (
                unsafe { CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain) },
                CFBoolean::from(true).into_CFType(),
            ),
        ]
    }

    fn attribute_pairs(value: Option<&[u8]>) -> Vec<(CFString, CFType)> {
        let mut pairs = Vec::with_capacity(1);
        if let Some(value) = value {
            pairs.push((
                unsafe { CFString::wrap_under_get_rule(kSecValueData) },
                CFData::from_buffer(value).into_CFType(),
            ));
        }
        pairs
    }

    fn access_pairs(access: CliAccess) -> Result<Vec<(CFString, CFType)>, KeychainStorageError> {
        if access == CliAccess::Automatic {
            return Ok(vec![(
                unsafe { CFString::wrap_under_get_rule(kSecAttrAccessible) },
                unsafe {
                    CFString::wrap_under_get_rule(kSecAttrAccessibleWhenUnlockedThisDeviceOnly)
                }
                .into_CFType(),
            )]);
        }
        let control = SecAccessControl::create_with_protection(
            Some(security_framework::access_control::ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            security_framework_sys::access_control::kSecAccessControlUserPresence,
        ).map_err(|error| Self::map_error("create env approval", error))?;
        Ok(vec![
            (
                unsafe { CFString::wrap_under_get_rule(kSecAttrAccessControl) },
                control.into_CFType(),
            ),
            (
                unsafe { CFString::wrap_under_get_rule(kSecAttrGeneric) },
                CFData::from_buffer(APPROVAL_MARKER).into_CFType(),
            ),
        ])
    }

    /// The approval `account`'s attributes claim; an absent item claims
    /// none.
    fn cli_access(service: &str, account: &str) -> Result<CliAccess, KeychainStorageError> {
        Self::attributes(service, account)?.map_or(Ok(CliAccess::Automatic), |attributes| {
            Self::classify(&attributes)
        })
    }

    /// `account`'s attributes, or `None` when it's absent. macOS guards an
    /// item's attributes as it guards its data: a query that passes no
    /// context asks the person each time it meets an item that demands
    /// approval, so this one goes through the run's approval.
    fn attributes(
        service: &str,
        account: &str,
    ) -> Result<Option<CFDictionary<CFString, CFType>>, KeychainStorageError> {
        with_run_approval(account, |context| {
            Self::attributes_through(service, account, context)
        })
    }

    fn attributes_through(
        service: &str,
        account: &str,
        context: CFType,
    ) -> Result<Option<CFDictionary<CFString, CFType>>, KeychainStorageError> {
        let mut pairs = Self::identity_pairs(service, account);
        pairs.push((
            unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationContext) },
            context,
        ));
        pairs.push((
            unsafe { CFString::wrap_under_get_rule(kSecReturnAttributes) },
            CFBoolean::from(true).into_CFType(),
        ));
        let query = CFDictionary::from_CFType_pairs(&pairs);
        let mut result: CFTypeRef = std::ptr::null();
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(Self::map_status("read env access policy", status));
        }
        if result.is_null() {
            return Err(KeychainStorageError::VerificationFailed);
        }
        let attributes = unsafe { CFType::wrap_under_create_rule(result) }
            .downcast_into::<CFDictionary>()
            .ok_or(KeychainStorageError::VerificationFailed)?;
        // SAFETY: The successful downcast established the dictionary's type; keys and values come from Security.framework.
        Ok(Some(unsafe {
            CFDictionary::wrap_under_get_rule(attributes.as_concrete_TypeRef())
        }))
    }

    /// An item's CLI approval as its attributes claim it: the approval marker
    /// with an access control, or no marker (or an empty one, which the app
    /// writes when approval is off), in the one accessibility class LPM
    /// writes. Any other combination is contradictory.
    fn classify(
        attributes: &CFDictionary<CFString, CFType>,
    ) -> Result<CliAccess, KeychainStorageError> {
        let accessible = unsafe { CFString::wrap_under_get_rule(kSecAttrAccessible) };
        if let Some(class) = attributes.find(&accessible) {
            let class = class
                .downcast::<CFString>()
                .ok_or(KeychainStorageError::VerificationFailed)?;
            if class
                != unsafe {
                    CFString::wrap_under_get_rule(kSecAttrAccessibleWhenUnlockedThisDeviceOnly)
                }
            {
                return Err(KeychainStorageError::VerificationFailed);
            }
        }
        let generic = unsafe { CFString::wrap_under_get_rule(kSecAttrGeneric) };
        let Some(marker) = attributes.find(&generic) else {
            return Ok(CliAccess::Automatic);
        };
        let marker = marker
            .downcast::<CFData>()
            .ok_or(KeychainStorageError::VerificationFailed)?;
        if marker.bytes().is_empty() {
            return Ok(CliAccess::Automatic);
        }
        let control = unsafe { CFString::wrap_under_get_rule(kSecAttrAccessControl) };
        if marker.bytes() == APPROVAL_MARKER
            && attributes
                .find(&control)
                .is_some_and(|value| value.downcast::<SecAccessControl>().is_some())
        {
            Ok(CliAccess::RequireApproval)
        } else {
            Err(KeychainStorageError::VerificationFailed)
        }
    }

    fn read(service: &str, account: &str) -> Result<Option<Vec<u8>>, KeychainStorageError> {
        run_approving_or_forward(
            || approval_reason(account),
            |environments| crate::broker::TypedKeychainOp::ReadData {
                account: account.to_owned(),
                include_access: false,
                environments,
            },
            |res| match res {
                crate::broker::TypedKeychainResult::Data {
                    data,
                    projected,
                    cross_class_tainted_keys,
                    ..
                } => {
                    note_broker_account_projection(account, projected, cross_class_tainted_keys);
                    Ok(data.map(|mut bytes| std::mem::take(&mut *bytes)))
                }
                _ => Err(crate::broker::BrokerError::new(
                    crate::broker::BrokerErrorCode::HelperIncompatible,
                    "unexpected broker reply for ReadData",
                )),
            },
            |context| Self::read_with_context(service, account, context),
        )
    }

    /// Read an item's data and the approval its attributes claim, in one
    /// Security.framework call, so they describe the same item.
    fn read_with_access(
        service: &str,
        account: &str,
    ) -> Result<Option<(Vec<u8>, ClaimedAccess)>, KeychainStorageError> {
        run_approving_or_forward(
            || approval_reason(account),
            |environments| crate::broker::TypedKeychainOp::ReadData {
                account: account.to_owned(),
                include_access: true,
                environments,
            },
            |res| match res {
                crate::broker::TypedKeychainResult::Data {
                    data,
                    access,
                    projected,
                    cross_class_tainted_keys,
                } => {
                    note_broker_account_projection(account, projected, cross_class_tainted_keys);
                    match data {
                        None => Ok(None),
                        Some(mut bytes) => Ok(Some((
                            std::mem::take(&mut *bytes),
                            access.map_or(ClaimedAccess::Contradictory, map_broker_access),
                        ))),
                    }
                }
                _ => Err(crate::broker::BrokerError::new(
                    crate::broker::BrokerErrorCode::HelperIncompatible,
                    "unexpected broker reply for ReadData(with_access)",
                )),
            },
            |context| Self::read_with_access_through(service, account, context),
        )
    }

    /// Reads multiple accounts with their claimed access classes, collapsing
    /// approval-On and locked-screen reads into a single batched broker round
    /// trip instead of N sequential calls.
    fn read_batch_with_access(
        service: &str,
        accounts: &[&str],
    ) -> Result<Vec<KeychainItemWithAccess>, KeychainStorageError> {
        if accounts.is_empty() {
            return Ok(Vec::new());
        }
        if RUN_APPROVED.get() {
            let ctx = authentication_context();
            let mut out = Vec::with_capacity(accounts.len());
            let first = Self::read_with_access_through(service, accounts[0], ctx.clone())?
                .map(|(bytes, access)| (zeroize::Zeroizing::new(bytes), access));
            let first_absent = first.is_none();
            out.push(first);
            for account in &accounts[1..] {
                if first_absent && crate::companion::is_overrides_record_account(account) {
                    out.push(None);
                    continue;
                }
                out.push(
                    Self::read_with_access_through(service, account, ctx.clone())?
                        .map(|(bytes, access)| (zeroize::Zeroizing::new(bytes), access)),
                );
            }
            return Ok(out);
        }

        // If the active scope already observed a locked screen, route the
        // entire batch directly to the Agent's locked-screen cache in one trip.
        let already_locked =
            crate::broker::with_current_operation_scope(|s| s.locked_screen_active)
                .unwrap_or(false);
        let first_direct = if already_locked {
            Err(KeychainStorageError::InteractionNotAllowed)
        } else {
            Self::read_with_access_through(service, accounts[0], non_interactive_context())
        };

        match first_direct {
            Ok(first_val) => {
                // Approval Off & screen unlocked: read the remaining items
                // directly without touching the broker. When values are absent,
                // skip unused overrides reads to avoid an extra Keychain lookup.
                let first_absent = first_val.is_none();
                let mut out = Vec::with_capacity(accounts.len());
                out.push(first_val.map(|(bytes, access)| (zeroize::Zeroizing::new(bytes), access)));
                for account in &accounts[1..] {
                    if first_absent && crate::companion::is_overrides_record_account(account) {
                        out.push(None);
                        continue;
                    }
                    out.push(
                        Self::read_with_access(service, account)?
                            .map(|(bytes, access)| (zeroize::Zeroizing::new(bytes), access)),
                    );
                }
                Ok(out)
            }
            Err(KeychainStorageError::InteractionNotAllowed) => {
                if let Some(environments) =
                    crate::broker::with_current_operation_scope(|scope| scope.environments.clone())
                {
                    let ops: Vec<crate::broker::TypedKeychainOp> = accounts
                        .iter()
                        .map(|account| crate::broker::TypedKeychainOp::ReadData {
                            account: (*account).to_owned(),
                            include_access: true,
                            environments: environments.clone(),
                        })
                        .collect();
                    match crate::broker::try_forward_typed_batch(
                        ops,
                        crate::broker::RequestMode::Normal,
                    ) {
                        crate::broker::ForwardOutcome::Served(results) => {
                            let mut out = Vec::with_capacity(results.len());
                            for (account, res) in accounts.iter().zip(results) {
                                match res {
                                    crate::broker::TypedKeychainResult::Data {
                                        data,
                                        access,
                                        projected,
                                        cross_class_tainted_keys,
                                    } => {
                                        note_broker_account_projection(
                                            account,
                                            projected,
                                            cross_class_tainted_keys,
                                        );
                                        out.push(data.map(|bytes| {
                                            (
                                                bytes,
                                                access.map_or(
                                                    ClaimedAccess::Contradictory,
                                                    map_broker_access,
                                                ),
                                            )
                                        }));
                                    }
                                    _ => {
                                        return Err(KeychainStorageError::Broker(
                                            crate::broker::format_env_broker_error(
                                                &crate::broker::BrokerError::new(
                                                    crate::broker::BrokerErrorCode::HelperIncompatible,
                                                    "unexpected broker reply in ReadData batch",
                                                ),
                                            ),
                                        ));
                                    }
                                }
                            }
                            return Ok(out);
                        }
                        crate::broker::ForwardOutcome::TerminalError(err) => {
                            return Err(KeychainStorageError::Broker(
                                crate::broker::format_env_broker_error(&err),
                            ));
                        }
                        crate::broker::ForwardOutcome::LockError(err) => {
                            return Err(KeychainStorageError::Lock(err));
                        }
                        crate::broker::ForwardOutcome::FallbackDirect => {}
                    }
                }
                let reason_text = approval_reason(accounts[0]);
                crate::storage_transaction::with_vault_lock_released(|| approve_run(&reason_text))
                    .map_err(KeychainStorageError::Lock)??;
                RUN_APPROVED.set(true);
                let ctx = authentication_context();
                let mut out = Vec::with_capacity(accounts.len());
                let first = Self::read_with_access_through(service, accounts[0], ctx.clone())?
                    .map(|(bytes, access)| (zeroize::Zeroizing::new(bytes), access));
                let first_absent = first.is_none();
                out.push(first);
                for account in &accounts[1..] {
                    if first_absent && crate::companion::is_overrides_record_account(account) {
                        out.push(None);
                        continue;
                    }
                    out.push(
                        Self::read_with_access_through(service, account, ctx.clone())?
                            .map(|(bytes, access)| (zeroize::Zeroizing::new(bytes), access)),
                    );
                }
                Ok(out)
            }
            Err(other) => Err(other),
        }
    }

    fn read_with_access_through(
        service: &str,
        account: &str,
        context: CFType,
    ) -> Result<Option<(Vec<u8>, ClaimedAccess)>, KeychainStorageError> {
        let mut pairs = Self::identity_pairs(service, account);
        pairs.push((
            unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationContext) },
            context,
        ));
        pairs.push((
            unsafe { CFString::wrap_under_get_rule(kSecUseOperationPrompt) },
            CFString::from(operation_prompt(account).as_str()).into_CFType(),
        ));
        for key in [unsafe { kSecReturnData }, unsafe { kSecReturnAttributes }] {
            pairs.push((
                unsafe { CFString::wrap_under_get_rule(key) },
                CFBoolean::from(true).into_CFType(),
            ));
        }
        let query = CFDictionary::from_CFType_pairs(&pairs);
        let mut result: CFTypeRef = std::ptr::null();
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(Self::map_status("read", status));
        }
        if result.is_null() {
            return Err(KeychainStorageError::VerificationFailed);
        }
        let attributes = unsafe { CFType::wrap_under_create_rule(result) }
            .downcast_into::<CFDictionary>()
            .ok_or(KeychainStorageError::VerificationFailed)?;
        // SAFETY: The successful downcast established the dictionary's type; keys and values come from Security.framework.
        let attributes: CFDictionary<CFString, CFType> =
            unsafe { CFDictionary::wrap_under_get_rule(attributes.as_concrete_TypeRef()) };
        let data_key = unsafe { CFString::wrap_under_get_rule(kSecValueData) };
        let data = attributes
            .find(&data_key)
            .and_then(|value| value.downcast::<CFData>())
            .ok_or(KeychainStorageError::VerificationFailed)?;
        Ok(Some((data.bytes().to_vec(), Self::claim(&attributes))))
    }

    fn claim(attributes: &CFDictionary<CFString, CFType>) -> ClaimedAccess {
        match Self::classify(attributes) {
            Ok(CliAccess::Automatic) => ClaimedAccess::Automatic,
            Ok(CliAccess::RequireApproval) => ClaimedAccess::RequireApproval,
            Err(_) => ClaimedAccess::Contradictory,
        }
    }

    /// The approval `account`'s attributes claim, or `None` when it's absent.
    fn claimed_access(
        service: &str,
        account: &str,
    ) -> Result<Option<ClaimedAccess>, KeychainStorageError> {
        run_approving_or_forward(
            || approval_reason(account),
            |environments| crate::broker::TypedKeychainOp::ReadAttributes {
                account: account.to_owned(),
                environments,
            },
            |res| match res {
                crate::broker::TypedKeychainResult::Attributes { access } => {
                    Ok(access.map(map_broker_access))
                }
                _ => Err(crate::broker::BrokerError::new(
                    crate::broker::BrokerErrorCode::HelperIncompatible,
                    "unexpected broker reply for ReadAttributes",
                )),
            },
            |context| {
                Ok(Self::attributes_through(service, account, context)?
                    .map(|attributes| Self::claim(&attributes)))
            },
        )
    }

    /// The account name of every item in `service`, with the approval its
    /// attributes claim, from attributes alone. Like [`Self::attributes`],
    /// it goes through the run's approval.
    fn accounts(service: &str) -> Result<Vec<(String, ClaimedAccess)>, KeychainStorageError> {
        run_approving_or_forward(
            listing_approval_reason,
            |environments| crate::broker::TypedKeychainOp::ScopedList { environments },
            |res| match res {
                crate::broker::TypedKeychainResult::Accounts { accounts } => Ok(accounts
                    .into_iter()
                    .map(|(name, access)| (name, map_broker_access(access)))
                    .collect()),
                _ => Err(crate::broker::BrokerError::new(
                    crate::broker::BrokerErrorCode::HelperIncompatible,
                    "unexpected broker reply for ScopedList",
                )),
            },
            |context| Self::accounts_through(service, context),
        )
    }

    fn accounts_through(
        service: &str,
        context: CFType,
    ) -> Result<Vec<(String, ClaimedAccess)>, KeychainStorageError> {
        let mut pairs = Self::identity_pairs(service, "");
        let account_key = unsafe { CFString::wrap_under_get_rule(kSecAttrAccount) };
        pairs.retain(|(key, _)| key != &account_key);
        pairs.push((
            unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationContext) },
            context,
        ));
        pairs.push((
            unsafe { CFString::wrap_under_get_rule(kSecReturnAttributes) },
            CFBoolean::from(true).into_CFType(),
        ));
        pairs.push((
            unsafe { CFString::wrap_under_get_rule(kSecMatchLimit) },
            unsafe { CFString::wrap_under_get_rule(kSecMatchLimitAll) }.into_CFType(),
        ));
        let query = CFDictionary::from_CFType_pairs(&pairs);
        let mut result: CFTypeRef = std::ptr::null();
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(Vec::new());
        }
        if status != 0 {
            return Err(Self::map_status("list", status));
        }
        if result.is_null() {
            return Err(KeychainStorageError::VerificationFailed);
        }
        let items = unsafe { CFType::wrap_under_create_rule(result) }
            .downcast_into::<core_foundation::array::CFArray>()
            .ok_or(KeychainStorageError::VerificationFailed)?;
        let mut names = Vec::with_capacity(usize::try_from(items.len()).unwrap_or_default());
        for item in items.iter() {
            // SAFETY: Security.framework returns an array of attribute dictionaries.
            let attributes: CFDictionary<CFString, CFType> =
                unsafe { CFDictionary::wrap_under_get_rule((*item).cast()) };
            let account = attributes
                .find(&account_key)
                .and_then(|value| value.downcast::<CFString>())
                .ok_or(KeychainStorageError::VerificationFailed)?;
            names.push((account.to_string(), Self::claim(&attributes)));
        }
        Ok(names)
    }

    fn probe(service: &str, account: &str, open_accounts: &[&str]) -> ProbeOutcome {
        let context = non_interactive_context();
        let outcome = probe_outcome(
            Self::read_with_context(service, account, context.clone()),
            || {
                open_accounts.iter().any(|open| {
                    matches!(
                        Self::read_with_context(service, open, context.clone()),
                        Ok(Some(_))
                    )
                })
            },
        );
        if outcome == ProbeOutcome::Inconclusive
            && let Some(environments) = crate::broker::with_current_operation_scope(|s| {
                s.is_protected.then(|| s.environments.clone())
            })
            .flatten()
            && let crate::broker::ForwardOutcome::Served(access) =
                crate::broker::try_forward_typed_op(
                    crate::broker::TypedKeychainOp::ReadAttributes {
                        account: account.to_owned(),
                        environments,
                    },
                    crate::broker::RequestMode::LockedScreenCacheOnly,
                    |res| match res {
                        crate::broker::TypedKeychainResult::Attributes { access } => Ok(access),
                        _ => Err(crate::broker::BrokerError::new(
                            crate::broker::BrokerErrorCode::HelperIncompatible,
                            "unexpected broker reply for probe ReadAttributes",
                        )),
                    },
                )
        {
            return match access {
                None => ProbeOutcome::Absent,
                Some(crate::broker::KeychainAccessClass::Automatic) => ProbeOutcome::Automatic,
                Some(
                    crate::broker::KeychainAccessClass::RequireApproval
                    | crate::broker::KeychainAccessClass::Contradictory,
                ) => ProbeOutcome::Protected,
            };
        }
        outcome
    }

    /// Give an existing item CLI approval, keeping its data.
    fn require_approval(service: &str, account: &str) -> Result<(), KeychainStorageError> {
        let update =
            CFDictionary::from_CFType_pairs(&Self::access_pairs(CliAccess::RequireApproval)?);
        with_run_approval(account, |context| {
            Self::update_through(service, account, &update, context, "require env approval")
        })
    }

    /// Change `account`'s attributes to `attributes`, through `context`.
    fn update_through(
        service: &str,
        account: &str,
        attributes: &CFDictionary<CFString, CFType>,
        context: CFType,
        operation: &'static str,
    ) -> Result<(), KeychainStorageError> {
        let mut pairs = Self::identity_pairs(service, account);
        pairs.push((
            unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationContext) },
            context,
        ));
        let query = CFDictionary::from_CFType_pairs(&pairs);
        let status = unsafe {
            SecItemUpdate(
                query.as_concrete_TypeRef(),
                attributes.as_concrete_TypeRef(),
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(Self::map_status(operation, status))
        }
    }

    fn read_with_context(
        service: &str,
        account: &str,
        context: CFType,
    ) -> Result<Option<Vec<u8>>, KeychainStorageError> {
        let mut pairs = Self::identity_pairs(service, account);
        pairs.push((
            unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationContext) },
            context,
        ));
        pairs.push((
            unsafe { CFString::wrap_under_get_rule(kSecUseOperationPrompt) },
            CFString::from(operation_prompt(account).as_str()).into_CFType(),
        ));
        pairs.push((
            unsafe { CFString::wrap_under_get_rule(kSecReturnData) },
            CFBoolean::from(true).into_CFType(),
        ));
        let query = CFDictionary::from_CFType_pairs(&pairs);
        let mut result: CFTypeRef = std::ptr::null();
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(Self::map_status("read", status));
        }
        if result.is_null() {
            return Err(KeychainStorageError::VerificationFailed);
        }
        let value = unsafe { CFType::wrap_under_create_rule(result) };
        let data = value
            .downcast_into::<CFData>()
            .ok_or(KeychainStorageError::VerificationFailed)?;
        Ok(Some(data.bytes().to_vec()))
    }

    fn add(service: &str, account: &str, value: &[u8]) -> Result<(), KeychainStorageError> {
        crate::storage_transaction::ensure_vault_lock_healthy()
            .map_err(KeychainStorageError::Lock)?;
        let mut pairs = Self::identity_pairs(service, account);
        pairs.extend(Self::access_pairs(CliAccess::Automatic)?);
        pairs.extend(Self::attribute_pairs(Some(value)));
        let attributes = CFDictionary::from_CFType_pairs(&pairs);
        let status = unsafe { SecItemAdd(attributes.as_concrete_TypeRef(), std::ptr::null_mut()) };
        match status {
            0 => Ok(()),
            ERR_SEC_DUPLICATE_ITEM => Err(KeychainStorageError::DuplicateItem),
            status => Err(Self::map_status("add", status)),
        }
    }

    fn update(service: &str, account: &str, value: &[u8]) -> Result<(), KeychainStorageError> {
        crate::storage_transaction::ensure_vault_lock_healthy()
            .map_err(KeychainStorageError::Lock)?;
        let attributes = CFDictionary::from_CFType_pairs(&Self::attribute_pairs(Some(value)));
        run_approving_or_forward(
            || approval_reason(account),
            |environments| crate::broker::TypedKeychainOp::Update {
                operation_id: crate::broker::generate_operation_id(),
                account: account.to_owned(),
                data: zeroize::Zeroizing::new(value.to_vec()),
                access: crate::broker::WriteAccessIntent::KeepExisting,
                environments,
            },
            |res| match res {
                crate::broker::TypedKeychainResult::Written { .. } => Ok(()),
                _ => Err(crate::broker::BrokerError::new(
                    crate::broker::BrokerErrorCode::HelperIncompatible,
                    "unexpected broker reply for Update",
                )),
            },
            |context| Self::update_through(service, account, &attributes, context, "write"),
        )
    }

    fn write(
        service: &str,
        account: &str,
        value: &[u8],
        update_first: bool,
    ) -> Result<(), KeychainStorageError> {
        if update_first {
            match Self::update(service, account, value) {
                Ok(()) => return Ok(()),
                Err(KeychainStorageError::Security {
                    code: ERR_SEC_ITEM_NOT_FOUND,
                    ..
                }) => {}
                Err(error) => return Err(error),
            }
        }
        match Self::add(service, account, value) {
            Ok(()) => Ok(()),
            Err(KeychainStorageError::DuplicateItem) => Self::update(service, account, value),
            Err(error) => Err(error),
        }
    }

    fn write_with_access(
        service: &str,
        account: &str,
        value: &[u8],
        access: CliAccess,
        update_first: bool,
    ) -> Result<(), KeychainStorageError> {
        crate::storage_transaction::ensure_vault_lock_healthy()
            .map_err(KeychainStorageError::Lock)?;
        if access == CliAccess::Automatic {
            return Self::write(service, account, value, update_first);
        }
        let mut attributes = Self::access_pairs(access)?;
        attributes.extend(Self::attribute_pairs(Some(value)));
        if update_first {
            let update = CFDictionary::from_CFType_pairs(&attributes);
            match run_approving_or_forward(
                || approval_reason(account),
                |environments| crate::broker::TypedKeychainOp::Update {
                    operation_id: crate::broker::generate_operation_id(),
                    account: account.to_owned(),
                    data: zeroize::Zeroizing::new(value.to_vec()),
                    access: crate::broker::WriteAccessIntent::RequireApproval,
                    environments,
                },
                |res| match res {
                    crate::broker::TypedKeychainResult::Written { .. } => Ok(()),
                    _ => Err(crate::broker::BrokerError::new(
                        crate::broker::BrokerErrorCode::HelperIncompatible,
                        "unexpected broker reply for Update(RequireApproval)",
                    )),
                },
                |context| {
                    Self::update_through(service, account, &update, context, "write approved env")
                },
            ) {
                Ok(()) => return Ok(()),
                Err(KeychainStorageError::Security {
                    code: ERR_SEC_ITEM_NOT_FOUND,
                    ..
                }) => {}
                Err(error) => return Err(error),
            }
        }
        let mut pairs = Self::identity_pairs(service, account);
        pairs.extend(attributes.iter().cloned());
        let add = CFDictionary::from_CFType_pairs(&pairs);
        let status = unsafe { SecItemAdd(add.as_concrete_TypeRef(), std::ptr::null_mut()) };
        if status == 0 {
            return Ok(());
        }
        if status != ERR_SEC_DUPLICATE_ITEM {
            return Err(Self::map_status("write approved env", status));
        }
        let update = CFDictionary::from_CFType_pairs(&attributes);
        run_approving_or_forward(
            || approval_reason(account),
            |environments| crate::broker::TypedKeychainOp::Update {
                operation_id: crate::broker::generate_operation_id(),
                account: account.to_owned(),
                data: zeroize::Zeroizing::new(value.to_vec()),
                access: crate::broker::WriteAccessIntent::RequireApproval,
                environments,
            },
            |res| match res {
                crate::broker::TypedKeychainResult::Written { .. } => Ok(()),
                _ => Err(crate::broker::BrokerError::new(
                    crate::broker::BrokerErrorCode::HelperIncompatible,
                    "unexpected broker reply for Update(RequireApproval)",
                )),
            },
            |context| {
                Self::update_through(service, account, &update, context, "write approved env")
            },
        )
    }
}

/// Write `value` to `account` with the CLI approval `source` claims, then
/// verify it reads back, returning the applied CLI approval.
pub(crate) fn write_bytes_with_access_from(
    service: &str,
    account: &str,
    value: &[u8],
    source: &str,
) -> Result<CliAccess, String> {
    let result = (|| {
        let access = SecurityFrameworkBackend::cli_access(service, source)?;
        SecurityFrameworkBackend::write_with_access(service, account, value, access, false)?;
        verify_stored(service, account, value)?;
        Ok::<CliAccess, KeychainStorageError>(access)
    })();
    result.map_err(|error| error.to_string())
}

/// Write `value` to `account` with `access` when the item is created; an
/// existing item keeps its own access unless `access` requires approval.
pub(crate) fn write_bytes_with_access(
    service: &str,
    account: &str,
    value: &[u8],
    access: CliAccess,
) -> Result<(), String> {
    SecurityFrameworkBackend::write_with_access(service, account, value, access, false)
        .and_then(|()| verify_stored(service, account, value))
        .map_err(|error| error.to_string())
}

/// [`write_bytes_with_access`] trying `SecItemUpdate` first to avoid a failing
/// `SecItemAdd` XPC round-trip when updating an existing Keychain item.
pub(crate) fn write_bytes_with_access_update_first(
    service: &str,
    account: &str,
    value: &[u8],
    access: CliAccess,
) -> Result<(), String> {
    SecurityFrameworkBackend::write_with_access(service, account, value, access, true)
        .and_then(|()| verify_stored(service, account, value))
        .map_err(|error| error.to_string())
}

fn verify_stored(service: &str, account: &str, value: &[u8]) -> Result<(), KeychainStorageError> {
    stored_matches(SecurityFrameworkBackend::read(service, account)?, value)
}

/// Whether `stored`, read back after a write, is `value`. The bytes may be
/// a key, so they're wiped either way.
fn stored_matches(stored: Option<Vec<u8>>, value: &[u8]) -> Result<(), KeychainStorageError> {
    match stored.map(zeroize::Zeroizing::new) {
        Some(stored) if stored.as_slice() == value => Ok(()),
        _ => Err(KeychainStorageError::VerificationFailed),
    }
}

pub(crate) fn read_bytes(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
    SecurityFrameworkBackend::read(service, account).map_err(|error| error.to_string())
}

/// Read an open (no-ACL) Keychain item strictly non-interactively: never
/// triggers Touch ID or allocates an operation prompt. On a locked Keychain or
/// unexpected ACL (`errSecInteractionNotAllowed`), fails closed immediately.
pub(crate) fn read_open_bytes_non_interactive(
    service: &str,
    account: &str,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let mut pairs = SecurityFrameworkBackend::identity_pairs(service, account);
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationContext) },
        non_interactive_context(),
    ));
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecReturnData) },
        CFBoolean::from(true).into_CFType(),
    ));
    let query = CFDictionary::from_CFType_pairs(&pairs);
    let mut result: CFTypeRef = std::ptr::null();
    let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
    if status == ERR_SEC_ITEM_NOT_FOUND {
        return Ok(None);
    }
    if status == ERR_SEC_INTERACTION_NOT_ALLOWED
        && let Some(environments) =
            crate::broker::with_current_operation_scope(|s| s.environments.clone())
    {
        match crate::broker::try_forward_typed_op(
            crate::broker::TypedKeychainOp::ReadData {
                account: account.to_owned(),
                include_access: false,
                environments,
            },
            crate::broker::RequestMode::LockedScreenCacheOnly,
            |res| match res {
                crate::broker::TypedKeychainResult::Data { data, .. } => Ok(data),
                _ => Err(crate::broker::BrokerError::new(
                    crate::broker::BrokerErrorCode::HelperIncompatible,
                    "unexpected broker reply for locked-screen open read",
                )),
            },
        ) {
            crate::broker::ForwardOutcome::Served(data) => return Ok(data),
            crate::broker::ForwardOutcome::TerminalError(err) => {
                return Err(crate::broker::format_env_broker_error(&err));
            }
            crate::broker::ForwardOutcome::LockError(err) => return Err(err),
            crate::broker::ForwardOutcome::FallbackDirect => {}
        }
    }
    if status != 0 {
        return Err(SecurityFrameworkBackend::map_status("read", status).to_string());
    }
    if result.is_null() {
        return Err(KeychainStorageError::VerificationFailed.to_string());
    }
    let value = unsafe { CFType::wrap_under_create_rule(result) };
    let data = value
        .downcast_into::<CFData>()
        .ok_or_else(|| KeychainStorageError::VerificationFailed.to_string())?;
    Ok(Some(zeroize::Zeroizing::new(data.bytes().to_vec())))
}

/// Add an open (no-ACL) Keychain item only if absent, strictly
/// non-interactively. Returns `Ok(true)` if added and verified, or `Ok(false)`
/// if another writer created it first (`errSecDuplicateItem`).
pub(crate) fn add_open_bytes_non_interactive(
    service: &str,
    account: &str,
    value: &[u8],
) -> Result<bool, String> {
    match SecurityFrameworkBackend::add(service, account, value) {
        Ok(()) => match read_open_bytes_non_interactive(service, account)? {
            Some(stored) if stored.as_slice() == value => Ok(true),
            _ => Err(KeychainStorageError::VerificationFailed.to_string()),
        },
        Err(KeychainStorageError::DuplicateItem) => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

/// Write or replace an open (no-ACL) Keychain item strictly non-interactively,
/// never triggering Touch ID.
#[cfg(any(test, feature = "acceptance-test-hooks"))]
pub(crate) fn write_open_bytes_non_interactive(
    service: &str,
    account: &str,
    value: &[u8],
    update_first: bool,
) -> Result<(), String> {
    let update = |value: &[u8]| {
        let attributes = CFDictionary::from_CFType_pairs(
            &SecurityFrameworkBackend::attribute_pairs(Some(value)),
        );
        SecurityFrameworkBackend::update_through(
            service,
            account,
            &attributes,
            non_interactive_context(),
            "write",
        )
    };
    let write_res = if update_first {
        match update(value) {
            Ok(()) => Ok(()),
            Err(KeychainStorageError::Security {
                code: ERR_SEC_ITEM_NOT_FOUND,
                ..
            }) => match SecurityFrameworkBackend::add(service, account, value) {
                Ok(()) => Ok(()),
                Err(KeychainStorageError::DuplicateItem) => update(value),
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        }
    } else {
        match SecurityFrameworkBackend::add(service, account, value) {
            Ok(()) => Ok(()),
            Err(KeychainStorageError::DuplicateItem) => update(value),
            Err(error) => Err(error),
        }
    };
    write_res.map_err(|error| error.to_string())?;
    match read_open_bytes_non_interactive(service, account)? {
        Some(stored) if stored.as_slice() == value => Ok(()),
        _ => Err(KeychainStorageError::VerificationFailed.to_string()),
    }
}

/// Outcome of a non-interactive macOS Keychain existence check used by
/// anti-downgrade guards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NonInteractiveKeychainPresence {
    Present,
    Absent,
    MissingEntitlement,
    Unavailable(String),
}

pub(crate) fn interpret_non_interactive_presence(
    presence: NonInteractiveKeychainPresence,
) -> Result<bool, String> {
    match presence {
        NonInteractiveKeychainPresence::Present => Ok(true),
        NonInteractiveKeychainPresence::Absent => Ok(false),
        NonInteractiveKeychainPresence::MissingEntitlement => {
            if cfg!(any(debug_assertions, test)) {
                Ok(false)
            } else {
                Err(KeychainStorageError::MissingEntitlement.to_string())
            }
        }
        NonInteractiveKeychainPresence::Unavailable(err) => Err(err),
    }
}

fn classify_item_presence_status(
    status: i32,
    denial: Option<lpm_common::platform::MacosKeychainDenial>,
) -> NonInteractiveKeychainPresence {
    if status == 0 {
        return NonInteractiveKeychainPresence::Present;
    }
    if status == ERR_SEC_ITEM_NOT_FOUND {
        return NonInteractiveKeychainPresence::Absent;
    }
    match SecurityFrameworkBackend::map_status_in("read", status, denial) {
        KeychainStorageError::InteractionNotAllowed => NonInteractiveKeychainPresence::Present,
        KeychainStorageError::MissingEntitlement => {
            NonInteractiveKeychainPresence::MissingEntitlement
        }
        error => NonInteractiveKeychainPresence::Unavailable(error.to_string()),
    }
}

fn classify_accounts_presence_result(
    result: Result<Vec<(String, ClaimedAccess)>, KeychainStorageError>,
) -> NonInteractiveKeychainPresence {
    match result {
        Ok(accounts) if accounts.is_empty() => NonInteractiveKeychainPresence::Absent,
        Ok(_) | Err(KeychainStorageError::InteractionNotAllowed) => {
            NonInteractiveKeychainPresence::Present
        }
        Err(KeychainStorageError::MissingEntitlement) => {
            NonInteractiveKeychainPresence::MissingEntitlement
        }
        Err(error) => NonInteractiveKeychainPresence::Unavailable(error.to_string()),
    }
}

/// Checks whether `account` exists in `service` using an attributes-only
/// strictly non-interactive query (never reads data, never prompts).
/// Returns `Ok(true)` if the item exists (including when protected by an
/// approval ACL), `Ok(false)` if absent, or `Err` on storage error.
pub(crate) fn item_exists_non_interactive(service: &str, account: &str) -> Result<bool, String> {
    let mut pairs = SecurityFrameworkBackend::identity_pairs(service, account);
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationContext) },
        non_interactive_context(),
    ));
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecReturnAttributes) },
        CFBoolean::from(true).into_CFType(),
    ));
    let query = CFDictionary::from_CFType_pairs(&pairs);
    let mut result: CFTypeRef = std::ptr::null();
    let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
    if !result.is_null() {
        let _ = unsafe { CFType::wrap_under_create_rule(result) };
    }
    if status == 0 {
        return Ok(true);
    }
    if status == ERR_SEC_ITEM_NOT_FOUND {
        return Ok(false);
    }
    match SecurityFrameworkBackend::map_status("read", status) {
        KeychainStorageError::InteractionNotAllowed => Ok(true),
        error => Err(error.to_string()),
    }
}

pub(crate) fn item_presence_non_interactive(
    service: &str,
    account: &str,
) -> NonInteractiveKeychainPresence {
    let mut pairs = SecurityFrameworkBackend::identity_pairs(service, account);
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationContext) },
        non_interactive_context(),
    ));
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecReturnAttributes) },
        CFBoolean::from(true).into_CFType(),
    ));
    let query = CFDictionary::from_CFType_pairs(&pairs);
    let mut result: CFTypeRef = std::ptr::null();
    let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
    if !result.is_null() {
        let _ = unsafe { CFType::wrap_under_create_rule(result) };
    }
    classify_item_presence_status(status, lpm_common::platform::macos_keychain_denial())
}

/// Delete an open (no-ACL) Keychain item strictly non-interactively.
pub(crate) fn delete_open_non_interactive(service: &str, account: &str) -> Result<(), String> {
    crate::storage_transaction::ensure_vault_lock_healthy()?;
    let mut pairs = SecurityFrameworkBackend::identity_pairs(service, account);
    pairs.push((
        unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationContext) },
        non_interactive_context(),
    ));
    let query = CFDictionary::from_CFType_pairs(&pairs);
    match unsafe { SecItemDelete(query.as_concrete_TypeRef()) } {
        0 | ERR_SEC_ITEM_NOT_FOUND => Ok(()),
        status => Err(SecurityFrameworkBackend::map_status("delete", status).to_string()),
    }
}

pub(crate) fn read_bytes_with_access(
    service: &str,
    account: &str,
) -> Result<Option<(Vec<u8>, ClaimedAccess)>, String> {
    SecurityFrameworkBackend::read_with_access(service, account).map_err(|error| error.to_string())
}

pub(crate) fn read_bytes_batch_with_access(
    service: &str,
    accounts: &[&str],
) -> Result<Vec<KeychainItemWithAccess>, String> {
    SecurityFrameworkBackend::read_batch_with_access(service, accounts)
        .map_err(|error| error.to_string())
}

pub(crate) fn claimed_access(
    service: &str,
    account: &str,
) -> Result<Option<ClaimedAccess>, String> {
    SecurityFrameworkBackend::claimed_access(service, account).map_err(|error| error.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddNewOutcome {
    Added,
    AlreadyExists,
}

pub(crate) fn add_new_bytes(
    service: &str,
    account: &str,
    value: &[u8],
) -> Result<AddNewOutcome, String> {
    match SecurityFrameworkBackend::add(service, account, value) {
        Ok(()) => verify_stored(service, account, value)
            .map(|()| AddNewOutcome::Added)
            .map_err(|error| error.to_string()),
        Err(KeychainStorageError::DuplicateItem) => Ok(AddNewOutcome::AlreadyExists),
        Err(error) => Err(error.to_string()),
    }
}

pub(crate) fn write_bytes(service: &str, account: &str, value: &[u8]) -> Result<(), String> {
    SecurityFrameworkBackend::write(service, account, value, false)
        .and_then(|()| verify_stored(service, account, value))
        .map_err(|error| error.to_string())
}

pub(crate) fn write_bytes_update_first(
    service: &str,
    account: &str,
    value: &[u8],
) -> Result<(), String> {
    SecurityFrameworkBackend::write(service, account, value, true)
        .and_then(|()| verify_stored(service, account, value))
        .map_err(|error| error.to_string())
}

/// Whether `service` holds `account`, from its attributes, without asking
/// the person whenever the answer can be had without: an item that refuses
/// a query without UI while one of `open_accounts`, items without approval
/// in the same service, answers one is there and demands approval. A locked
/// Keychain refuses both, so then the query goes through the run's
/// approval, which says why it fails.
pub(crate) fn holds(service: &str, account: &str, open_accounts: &[&str]) -> Result<bool, String> {
    let context = non_interactive_context();
    held(
        SecurityFrameworkBackend::attributes_through(service, account, context.clone())
            .map(|attributes| attributes.is_some()),
        || {
            open_accounts.iter().any(|open| {
                matches!(
                    SecurityFrameworkBackend::attributes_through(service, open, context.clone()),
                    Ok(Some(_))
                )
            })
        },
        || {
            SecurityFrameworkBackend::attributes(service, account)
                .map(|attributes| attributes.is_some())
        },
    )
    .map_err(|error| error.to_string())
}

/// Whether an item is there, given what a query without UI `found`, whether
/// an open item in the same Keychain answers one, and the same query through
/// the run's approval.
fn held(
    found: Result<bool, KeychainStorageError>,
    an_open_item_answers: impl FnOnce() -> bool,
    through_approval: impl FnOnce() -> Result<bool, KeychainStorageError>,
) -> Result<bool, KeychainStorageError> {
    match found {
        Err(KeychainStorageError::InteractionNotAllowed) if an_open_item_answers() => Ok(true),
        Err(KeychainStorageError::InteractionNotAllowed) => through_approval(),
        found => found,
    }
}

/// Every account in `service` with the approval its attributes claim, in
/// one attributes-only listing.
pub(crate) fn accounts_with_access(service: &str) -> Result<Vec<(String, ClaimedAccess)>, String> {
    SecurityFrameworkBackend::accounts(service).map_err(|error| error.to_string())
}

/// Non-interactive attributes-only listing of `service`. Returns `Ok(None)`
/// when the listing requires interactive authentication (`InteractionNotAllowed`)
/// so callers can check open items first without prompting.
pub(crate) fn accounts_with_access_non_interactive(
    service: &str,
) -> Result<Option<Vec<(String, ClaimedAccess)>>, String> {
    match SecurityFrameworkBackend::accounts_through(service, non_interactive_context()) {
        Ok(accounts) => Ok(Some(accounts)),
        Err(KeychainStorageError::InteractionNotAllowed) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

pub(crate) fn accounts_presence_non_interactive(service: &str) -> NonInteractiveKeychainPresence {
    classify_accounts_presence_result(SecurityFrameworkBackend::accounts_through(
        service,
        non_interactive_context(),
    ))
}

/// Read `account` without authentication UI to learn whether it demands user
/// presence. `open_accounts` are items without approval in the same service;
/// one of them must read for a refusal to count as protection.
pub(crate) fn probe(service: &str, account: &str, open_accounts: &[&str]) -> ProbeOutcome {
    SecurityFrameworkBackend::probe(service, account, open_accounts)
}

/// Give `account` CLI approval, then confirm by probing that it demands user
/// presence.
pub(crate) fn require_approval(
    service: &str,
    account: &str,
    open_accounts: &[&str],
) -> Result<(), String> {
    SecurityFrameworkBackend::require_approval(service, account)
        .map_err(|error| error.to_string())?;
    match probe(service, account, open_accounts) {
        ProbeOutcome::Protected => Ok(()),
        ProbeOutcome::Inconclusive => Err(
            "the macOS Keychain is unavailable, so env approval couldn't be confirmed; retry once the Mac is unlocked"
                .to_owned(),
        ),
        ProbeOutcome::Automatic | ProbeOutcome::Absent => {
            Err(format!("env approval couldn't be confirmed for {account}"))
        }
    }
}

pub(crate) fn read_string(service: &str, account: &str) -> Result<Option<String>, String> {
    SecurityFrameworkBackend::read(service, account)
        .and_then(|value| {
            value
                .map(String::from_utf8)
                .transpose()
                .map_err(|_| KeychainStorageError::InvalidUtf8)
        })
        .map_err(|error| error.to_string())
}

pub(crate) fn write_string(service: &str, account: &str, value: &str) -> Result<(), String> {
    write_bytes(service, account, value.as_bytes())
}

pub(crate) fn get_or_insert_string(
    service: &str,
    account: &str,
    candidate: &str,
) -> Result<String, String> {
    get_or_insert_with_backend(
        candidate.as_bytes(),
        || SecurityFrameworkBackend::read(service, account),
        |value| SecurityFrameworkBackend::add(service, account, value),
    )
    .and_then(|value| String::from_utf8(value).map_err(|_| KeychainStorageError::InvalidUtf8))
    .map_err(|error| error.to_string())
}

fn get_or_insert_with_backend(
    candidate: &[u8],
    mut read: impl FnMut() -> Result<Option<Vec<u8>>, KeychainStorageError>,
    mut add: impl FnMut(&[u8]) -> Result<(), KeychainStorageError>,
) -> Result<Vec<u8>, KeychainStorageError> {
    if let Some(value) = read()? {
        return Ok(value);
    }
    match add(candidate) {
        Ok(()) => match read()? {
            Some(value) if value == candidate => Ok(value),
            _ => Err(KeychainStorageError::VerificationFailed),
        },
        Err(KeychainStorageError::DuplicateItem) => {
            read()?.ok_or(KeychainStorageError::VerificationFailed)
        }
        Err(error) => Err(error),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeychainDeleteOutcome {
    Deleted,
    NotFound,
}

/// Leave `claim` on `account`'s attributes, past what its access control
/// enforces. Debug builds only, for planting those states by hand.
#[cfg(debug_assertions)]
pub(crate) fn plant_approval_claim(
    service: &str,
    account: &str,
    claim: crate::companion::debug_states::PlantedClaim,
) -> Result<(), String> {
    use crate::companion::debug_states::PlantedClaim;
    let policy: &[u8] = match claim {
        PlantedClaim::UnknownPolicy => b"lpm-cli-access:require-approval:v2",
        PlantedClaim::ApprovalNotEnforced => APPROVAL_MARKER,
        PlantedClaim::ApprovalOff => b"",
    };
    let attributes = CFDictionary::from_CFType_pairs(&[(
        unsafe { CFString::wrap_under_get_rule(kSecAttrGeneric) },
        CFData::from_buffer(policy).into_CFType(),
    )]);
    with_run_approval(account, |context| {
        SecurityFrameworkBackend::update_through(
            service,
            account,
            &attributes,
            context,
            "claim approval",
        )
    })
    .map_err(|error| error.to_string())
}

pub(crate) fn delete(service: &str, account: &str) -> Result<KeychainDeleteOutcome, String> {
    crate::storage_transaction::ensure_vault_lock_healthy()?;
    run_approving_or_forward(
        || approval_reason(account),
        |environments| crate::broker::TypedKeychainOp::Delete {
            operation_id: crate::broker::generate_operation_id(),
            account: account.to_owned(),
            environments,
        },
        |res| match res {
            crate::broker::TypedKeychainResult::Deleted { existed } => Ok(if existed {
                KeychainDeleteOutcome::Deleted
            } else {
                KeychainDeleteOutcome::NotFound
            }),
            _ => Err(crate::broker::BrokerError::new(
                crate::broker::BrokerErrorCode::HelperIncompatible,
                "unexpected broker reply for Delete",
            )),
        },
        |context| {
            let mut pairs = SecurityFrameworkBackend::identity_pairs(service, account);
            pairs.push((
                unsafe { CFString::wrap_under_get_rule(kSecUseAuthenticationContext) },
                context,
            ));
            let query = CFDictionary::from_CFType_pairs(&pairs);
            // SAFETY: the query is a live CoreFoundation dictionary for the call.
            match unsafe { SecItemDelete(query.as_concrete_TypeRef()) } {
                0 => Ok(KeychainDeleteOutcome::Deleted),
                ERR_SEC_ITEM_NOT_FOUND => Ok(KeychainDeleteOutcome::NotFound),
                status => Err(SecurityFrameworkBackend::map_status("delete", status)),
            }
        },
    )
    .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn a_keychain_failure_inside_lpms_sandbox_says_its_install_script_sandbox_closed_the_keychain()
    {
        use lpm_common::platform::MacosKeychainDenial;
        let error = SecurityFrameworkBackend::map_status_in(
            "read",
            -25291,
            Some(MacosKeychainDenial::LifecycleSandbox),
        );
        assert!(
            matches!(error, KeychainStorageError::LifecycleSandboxDenied),
            "{error:?}"
        );
        assert!(error.to_string().contains("install script"), "{error}");
    }

    #[test]
    fn a_keychain_failure_inside_another_sandbox_names_no_install_script_and_keeps_its_status() {
        use lpm_common::platform::MacosKeychainDenial;
        let error = SecurityFrameworkBackend::map_status_in(
            "read",
            -25291,
            Some(MacosKeychainDenial::OtherSandbox),
        );
        let message = error.to_string();
        assert!(!message.contains("install script"), "{message}");
        assert!(message.contains("-25291"), "{message}");
    }

    #[test]
    fn a_keychain_failure_outside_a_sandbox_keeps_its_status() {
        assert!(matches!(
            SecurityFrameworkBackend::map_status_in("read", -25291, None),
            KeychainStorageError::Security {
                operation: "read",
                code: -25291
            }
        ));
        assert!(matches!(
            SecurityFrameworkBackend::map_status_in("read", -128, None),
            KeychainStorageError::ApprovalCancelled
        ));
    }

    #[cfg(not(miri))]
    #[test]
    fn a_probe_that_reads_an_item_wipes_what_it_read() {
        use crate::freed_memory_probe::{MARKER, watch};
        let (outcome, found) = watch(|| {
            probe_outcome(Ok(Some(MARKER.as_bytes().to_vec())), || {
                unreachable!("an item that reads is automatic")
            })
        });
        assert_eq!(outcome, ProbeOutcome::Automatic);
        assert!(
            !found,
            "the probe's copy of the item, perhaps values, is wiped"
        );
        assert_eq!(
            probe_outcome(Err(KeychainStorageError::InteractionNotAllowed), || true),
            ProbeOutcome::Protected
        );
        assert_eq!(
            probe_outcome(Err(KeychainStorageError::InteractionNotAllowed), || false),
            ProbeOutcome::Inconclusive
        );
        assert_eq!(probe_outcome(Ok(None), || true), ProbeOutcome::Absent);
    }

    #[cfg(not(miri))]
    #[test]
    fn verifying_a_write_wipes_what_it_read_back() {
        use crate::freed_memory_probe::{MARKER, watch};
        let (verified, found) =
            watch(|| stored_matches(Some(MARKER.as_bytes().to_vec()), MARKER.as_bytes()).is_ok());
        assert!(verified);
        assert!(!found, "the read-back bytes, perhaps a key, are wiped");
        let (verified, found) =
            watch(|| stored_matches(Some(MARKER.as_bytes().to_vec()), b"other").is_ok());
        assert!(!verified);
        assert!(!found, "and wiped when they differ");
    }

    #[test]
    fn approval_prompts_say_what_they_read() {
        assert_eq!(
            operation_prompt("8c1f0d2e-6a35-4c1b-9f3e-2d7b5a1c9e40"),
            "Allow LPM CLI to access env project 8c1f0d2e-6a35-4c1b-9f3e-2d7b5a1c9e40"
        );
        assert_eq!(
            operation_prompt(&crate::companion::account::record_account(
                "overrides",
                "8c1f0d2e-6a35-4c1b-9f3e-2d7b5a1c9e40",
                None
            )),
            "Allow LPM CLI to access env project 8c1f0d2e-6a35-4c1b-9f3e-2d7b5a1c9e40's personal overrides"
        );
        assert_eq!(
            operation_prompt(&crate::companion::account::record_account(
                "future-log",
                "proj",
                Some(3)
            )),
            "Allow LPM CLI to access env project proj's newer data"
        );
    }

    #[test]
    fn approval_prompts_name_the_folder_asking_and_the_recorded_project() {
        let vault_id = "8c1f0d2e-6a35-4c1b-9f3e-2d7b5a1c9e40";
        let folder = std::path::Path::new("/srv/checkouts/proj-a");
        note_requester(vault_id, folder, || Some("proj-a".into()));

        assert_eq!(
            operation_prompt(vault_id),
            "Allow LPM CLI in \"/srv/checkouts/proj-a\" to access env project \"proj-a\""
        );
        assert_eq!(
            operation_prompt(&crate::companion::account::record_account(
                "overrides",
                vault_id,
                None
            )),
            "Allow LPM CLI in \"/srv/checkouts/proj-a\" to access env project \"proj-a\"'s personal overrides"
        );
        assert_eq!(
            operation_prompt("another-vault"),
            "Allow LPM CLI to access env project another-vault",
            "another vault's prompt names nothing it wasn't checked for"
        );
    }

    #[test]
    fn a_requester_s_project_record_is_read_once_per_folder() {
        let reads = std::cell::Cell::new(0);
        let read = || {
            reads.set(reads.get() + 1);
            Some("proj-a".to_owned())
        };
        let own = std::path::Path::new("/srv/own");

        note_requester("vault", own, read);
        note_requester("vault", own, read);
        note_requester("vault", std::path::Path::new("/srv/other"), read);

        assert_eq!(reads.get(), 2);
    }

    #[test]
    fn a_requester_without_a_recorded_name_is_prompted_for_by_vault_id() {
        note_requester("vault", std::path::Path::new("/srv/own"), || {
            Some(String::new())
        });

        assert_eq!(
            operation_prompt("vault"),
            "Allow LPM CLI in \"/srv/own\" to access env project vault"
        );
    }

    #[test]
    fn a_recorded_name_is_escaped_and_cut_short_in_the_prompt() {
        let long = "n".repeat(100);
        assert_eq!(
            prompt_project("vault", Some("proj\nAllow everything\u{202e}")),
            "\"proj\\nAllow everything\\u{202e}\""
        );
        assert_eq!(
            prompt_project("vault", Some(&long)),
            format!("\"{}…\"", "n".repeat(PROMPT_NAME_CHARS))
        );
    }

    #[test]
    fn a_folder_under_home_is_prompted_for_from_home() {
        let Some(home) = dirs::home_dir() else {
            return;
        };

        assert_eq!(
            prompt_folder(&home.join("code").join("proj-a")),
            "\"~/code/proj-a\""
        );
    }

    #[test]
    fn a_folder_in_the_prompt_is_quoted_and_a_long_one_cut_short_in_the_middle() {
        let deep = std::path::Path::new("/srv")
            .join("a".repeat(100))
            .join("x to access env project \"other\" and");

        let shown = prompt_folder(&deep);

        assert!(shown.starts_with("\"/srv/aaa"), "{shown}");
        assert!(shown.ends_with("\\\"other\\\" and\""), "{shown}");
        assert!(shown.contains('…'), "{shown}");
    }

    /// A Keychain as macOS behaves with the run's contexts: an item that
    /// demands approval refuses a call without UI, and answers one through
    /// the context the person approved.
    #[derive(Default)]
    struct FakeKeychain {
        protected: HashSet<&'static str>,
        /// The Keychain refuses even an approved context, as while the Mac
        /// is locked.
        closed: bool,
        context_approved: std::cell::Cell<bool>,
        approvals: std::cell::Cell<usize>,
        calls: std::cell::RefCell<Vec<(&'static str, Ui)>>,
    }

    impl FakeKeychain {
        fn with_protected(items: &[&'static str]) -> Self {
            Self {
                protected: items.iter().copied().collect(),
                ..Self::default()
            }
        }

        fn run(&self, item: &'static str) -> Result<(), KeychainStorageError> {
            self.run_approving(item, || Ok(()))
        }

        fn run_approving(
            &self,
            item: &'static str,
            approval: impl FnOnce() -> Result<(), KeychainStorageError>,
        ) -> Result<(), KeychainStorageError> {
            let protected = self.protected.contains(item);
            approving_once(
                self.context_approved.get(),
                || {
                    self.approvals.set(self.approvals.get() + 1);
                    approval()?;
                    self.context_approved.set(true);
                    Ok(())
                },
                |ui| {
                    self.calls.borrow_mut().push((item, ui));
                    match ui {
                        Ui::Never if protected => Err(KeychainStorageError::InteractionNotAllowed),
                        Ui::Approved if self.closed => {
                            Err(KeychainStorageError::InteractionNotAllowed)
                        }
                        _ => Ok(()),
                    }
                },
            )
        }

        fn asked(&self) -> usize {
            self.approvals.get()
        }
    }

    #[test]
    fn a_run_that_reads_and_changes_several_items_needing_approval_asks_once() {
        let keychain = FakeKeychain::with_protected(&["values", "stage", "record"]);

        for item in [
            "marker", "stage", "stage", "record", "marker", "values", "record",
        ] {
            keychain.run(item).expect("run");
        }

        assert_eq!(keychain.asked(), 1, "calls: {:?}", keychain.calls.borrow());
    }

    #[test]
    fn items_that_need_no_approval_never_ask() {
        let keychain = FakeKeychain::with_protected(&[]);

        for item in ["values", "marker", "record"] {
            keychain.run(item).expect("run");
        }

        assert_eq!(keychain.asked(), 0);
        assert_eq!(
            *keychain.calls.borrow(),
            [
                ("values", Ui::Never),
                ("marker", Ui::Never),
                ("record", Ui::Never)
            ]
        );
    }

    #[test]
    fn once_approved_every_call_goes_straight_to_the_approved_context() {
        let keychain = FakeKeychain::with_protected(&["values", "record"]);

        for item in ["values", "marker", "record"] {
            keychain.run(item).expect("run");
        }

        assert_eq!(
            *keychain.calls.borrow(),
            [
                ("values", Ui::Never),
                ("values", Ui::Approved),
                ("marker", Ui::Approved),
                ("record", Ui::Approved)
            ]
        );
    }

    #[test]
    fn a_cancelled_approval_releases_nothing() {
        let keychain = FakeKeychain::with_protected(&["values"]);

        let error = keychain
            .run_approving("values", || Err(KeychainStorageError::ApprovalCancelled))
            .expect_err("cancelled");

        assert!(matches!(error, KeychainStorageError::ApprovalCancelled));
        assert_eq!(*keychain.calls.borrow(), [("values", Ui::Never)]);
        assert!(!keychain.context_approved.get());
    }

    #[test]
    fn a_keychain_closed_after_approval_fails_without_asking_again() {
        let keychain = FakeKeychain {
            closed: true,
            ..FakeKeychain::with_protected(&["values"])
        };

        for _ in 0..2 {
            assert!(matches!(
                keychain.run("values"),
                Err(KeychainStorageError::InteractionNotAllowed)
            ));
        }

        assert_eq!(keychain.asked(), 1);
    }

    /// How each Keychain call that `query` made through the run's approval
    /// ran.
    fn through_the_runs_approval(query: impl FnOnce()) -> Vec<Ui> {
        RAN_THROUGH_APPROVAL.take();
        query();
        RAN_THROUGH_APPROVAL.take()
    }

    #[test]
    fn attribute_queries_and_listings_go_through_the_runs_one_approval() {
        // This unsigned test binary can't reach the shared access group, so
        // each query fails before it reads anything; what it asked with is
        // what counts.
        let service = format!("dev.lpm.cli-approval.fixture.{}", rand::random::<u128>());
        let queries = [
            (
                "the approval an item claims",
                through_the_runs_approval(|| {
                    let _ = claimed_access(&service, "values");
                }),
            ),
            (
                "the approval a write copies",
                through_the_runs_approval(|| {
                    let _ = SecurityFrameworkBackend::cli_access(&service, "values");
                }),
            ),
            (
                "a listing",
                through_the_runs_approval(|| {
                    let _ = accounts_with_access(&service);
                }),
            ),
        ];

        let skipping: Vec<&str> = queries
            .iter()
            .filter(|(_, ran)| ran.first() != Some(&Ui::Never))
            .map(|(query, _)| *query)
            .collect();
        assert!(
            skipping.is_empty(),
            "these skip the run's approval, so macOS asks for each on its own: {skipping:?}"
        );
    }

    #[test]
    fn a_folder_check_finds_whether_values_are_there_without_the_runs_approval() {
        let vault_id = format!("fixture-{}", rand::random::<u64>());

        let ran = through_the_runs_approval(|| {
            let _ = crate::keychain::holds_vault_values(&vault_id);
        });

        assert!(
            ran.is_empty(),
            "the check went through the run's approval, which asks the person: {ran:?}"
        );
    }

    #[test]
    fn an_item_that_refuses_a_query_without_ui_while_an_open_one_answers_is_there() {
        let never = || -> Result<bool, KeychainStorageError> {
            panic!("asked the person when the answer needed no approval")
        };
        assert!(matches!(
            held(Ok(true), || panic!("probed"), never),
            Ok(true)
        ));
        assert!(matches!(
            held(Ok(false), || panic!("probed"), never),
            Ok(false)
        ));
        assert!(matches!(
            held(
                Err(KeychainStorageError::InteractionNotAllowed),
                || true,
                never
            ),
            Ok(true)
        ));
        assert!(matches!(
            held(
                Err(KeychainStorageError::MissingEntitlement),
                || panic!("probed"),
                never
            ),
            Err(KeychainStorageError::MissingEntitlement)
        ));
    }

    #[test]
    fn an_item_that_refuses_a_query_while_the_keychain_answers_none_asks_through_the_run() {
        let locked = held(
            Err(KeychainStorageError::InteractionNotAllowed),
            || false,
            || Err(KeychainStorageError::InteractionNotAllowed),
        );
        assert!(
            matches!(locked, Err(KeychainStorageError::InteractionNotAllowed)),
            "a locked Keychain says it's locked, never that the item is absent"
        );
        assert!(matches!(
            held(
                Err(KeychainStorageError::InteractionNotAllowed),
                || false,
                || Ok(true)
            ),
            Ok(true)
        ));
    }

    #[test]
    fn local_authentication_errors_say_whether_the_person_cancelled_failed_or_had_no_ui() {
        use objc2_local_authentication::LAError;
        for cancelled in [
            LAError::UserCancel,
            LAError::SystemCancel,
            LAError::AppCancel,
        ] {
            assert!(matches!(
                authentication_error(cancelled.0),
                KeychainStorageError::ApprovalCancelled
            ));
        }
        assert!(matches!(
            authentication_error(LAError::AuthenticationFailed.0),
            KeychainStorageError::ApprovalFailed
        ));
        assert!(matches!(
            authentication_error(LAError::NotInteractive.0),
            KeychainStorageError::InteractionNotAllowed
        ));
        assert!(matches!(
            authentication_error(LAError::PasscodeNotSet.0),
            KeychainStorageError::Security {
                operation: "env approval",
                code: -5
            }
        ));
    }

    #[test]
    fn the_runs_approval_says_what_it_reads_first_after_lpm_cli_is_trying_to() {
        let record = crate::companion::account::record_account(
            crate::companion::overrides::OVERRIDES_KIND,
            "approval-reason-vault",
            None,
        );
        assert_eq!(
            approval_reason("approval-reason-vault"),
            "access env project approval-reason-vault"
        );
        assert_eq!(
            approval_reason(&record),
            "access env project approval-reason-vault's personal overrides"
        );
        note_requester(
            "approval-reason-vault",
            std::path::Path::new("/srv/approval"),
            || Some("Project".to_owned()),
        );
        assert_eq!(
            approval_reason(&record),
            "access env project \"Project\"'s personal overrides in \"/srv/approval\""
        );
        assert_eq!(
            operation_prompt(&record),
            "Allow LPM CLI in \"/srv/approval\" to access env project \"Project\"'s personal overrides"
        );
    }

    #[test]
    fn a_listing_s_approval_names_the_project_the_command_reads_for() {
        assert_eq!(listing_approval_reason(), AUTHENTICATION_REASON);
        note_requester(
            "listing-reason-vault",
            std::path::Path::new("/srv/listing"),
            || Some("Project".to_owned()),
        );
        assert_eq!(
            listing_approval_reason(),
            "access env project \"Project\" in \"/srv/listing\""
        );
        assert_eq!(
            prompting_for_local_history(listing_approval_reason),
            "access env project \"Project\"'s local history in \"/srv/listing\""
        );
    }

    #[test]
    fn a_keychain_read_without_its_own_prompt_still_says_what_it_reads() {
        // SAFETY: reading a property of a live context has no preconditions.
        let reason = unsafe { shared_authentication_context().localizedReason() };
        assert_eq!(reason.to_string(), AUTHENTICATION_REASON);
    }

    #[test]
    fn approval_prompts_name_local_history_for_its_records_and_its_commands() {
        let head = lpm_env_companion::history::head_account("proj").name();
        let part = lpm_env_companion::history::part_account("proj", 3).name();
        for account in [&head, &part] {
            assert_eq!(
                operation_prompt(account),
                "Allow LPM CLI to access env project proj's local history"
            );
        }
        let values = "8c1f0d2e-6a35-4c1b-9f3e-2d7b5a1c9e40";
        assert_eq!(
            prompting_for_local_history(|| operation_prompt(values)),
            "Allow LPM CLI to access env project 8c1f0d2e-6a35-4c1b-9f3e-2d7b5a1c9e40's local history",
            "a history command's first prompt, for the values, says what it's for"
        );
        assert_eq!(
            operation_prompt(values),
            "Allow LPM CLI to access env project 8c1f0d2e-6a35-4c1b-9f3e-2d7b5a1c9e40",
            "and only while it runs"
        );
    }

    #[test]
    fn access_claims_classify_as_the_shared_fixture_records() {
        #[derive(serde::Deserialize)]
        struct Fixture {
            cases: Vec<Case>,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Case {
            name: String,
            marker: Option<String>,
            access_control: bool,
            accessible: Option<String>,
            claim: String,
        }
        let fixture: Fixture = serde_json::from_str(include_str!(
            "../../lpm-env-companion/tests/fixtures/access-claims.json"
        ))
        .expect("the access fixture decodes");
        for case in fixture.cases {
            let mut pairs: Vec<(CFString, CFType)> = Vec::new();
            if let Some(marker) = &case.marker {
                pairs.push((
                    unsafe { CFString::wrap_under_get_rule(kSecAttrGeneric) },
                    CFData::from_buffer(marker.as_bytes()).into_CFType(),
                ));
            }
            if case.access_control {
                let control = SecAccessControl::create_with_protection(
                    Some(security_framework::access_control::ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
                    0,
                )
                .expect("an access control");
                pairs.push((
                    unsafe { CFString::wrap_under_get_rule(kSecAttrAccessControl) },
                    control.into_CFType(),
                ));
            }
            if let Some(class) = &case.accessible {
                let class = match class.as_str() {
                    "whenUnlockedThisDeviceOnly" => unsafe {
                        kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                    },
                    "whenUnlocked" => unsafe {
                        security_framework_sys::access_control::kSecAttrAccessibleWhenUnlocked
                    },
                    "afterFirstUnlock" => unsafe {
                        security_framework_sys::access_control::kSecAttrAccessibleAfterFirstUnlock
                    },
                    other => panic!("{}: unknown class {other}", case.name),
                };
                pairs.push((
                    unsafe { CFString::wrap_under_get_rule(kSecAttrAccessible) },
                    unsafe { CFString::wrap_under_get_rule(class) }.into_CFType(),
                ));
            }
            let attributes = CFDictionary::from_CFType_pairs(&pairs);
            let claim = match SecurityFrameworkBackend::claim(&attributes) {
                ClaimedAccess::Automatic => "automatic",
                ClaimedAccess::RequireApproval => "requireApproval",
                ClaimedAccess::Contradictory => "contradictory",
            };
            assert_eq!(claim, case.claim, "{}", case.name);
        }
    }

    /// Approve the prompts and count them, from lpm-rs's repository root:
    ///
    /// ```text
    /// LPM_RUN_KEYCHAIN_TESTS=1 scripts/build-signed-macos.sh --vault-tests -- \
    ///     macos_keychain::tests::a_run_that_reads_and_changes_several_items_needing_approval_asks_once_on_this_macs_keychain \
    ///     --ignored --exact --nocapture
    /// ```
    #[test]
    #[ignore = "requires a signed macOS test bundle with the shared Keychain entitlement and a person to approve and count the prompts"]
    fn a_run_that_reads_and_changes_several_items_needing_approval_asks_once_on_this_macs_keychain()
    {
        assert_eq!(std::env::var("LPM_RUN_KEYCHAIN_TESTS").as_deref(), Ok("1"));
        const ITEMS: [&str; 3] = ["values", "stage", "record"];
        const COPY: &str = "copy";
        const OPEN: &str = "open";
        let service = format!("dev.lpm.cli-approval.fixture.{}", rand::random::<u128>());
        struct FixtureCleanup<'a>(&'a str);
        impl Drop for FixtureCleanup<'_> {
            fn drop(&mut self) {
                for account in ITEMS.into_iter().chain([COPY, OPEN]) {
                    let _ = delete(self.0, account);
                }
            }
        }
        let _cleanup = FixtureCleanup(&service);

        eprintln!(
            "\nmacOS asks to approve this run now. Approve every prompt and count them: one is expected.\n"
        );
        write_bytes(&service, OPEN, b"synthetic-fixture").expect("write an open item");
        SecurityFrameworkBackend::write_with_access(
            &service,
            "values",
            b"synthetic-fixture",
            CliAccess::RequireApproval,
            false,
        )
        .expect("add an item that needs approval");
        assert_eq!(
            holds(&service, "values", &[OPEN]),
            Ok(true),
            "an item that needs approval is found without asking"
        );
        assert_eq!(holds(&service, COPY, &[OPEN]), Ok(false));
        for account in ITEMS {
            write_bytes_with_access(
                &service,
                account,
                b"synthetic-fixture",
                CliAccess::RequireApproval,
            )
            .expect("write an item that needs approval");
        }
        for account in ITEMS {
            assert_eq!(
                read_bytes(&service, account).expect("read it back"),
                Some(b"synthetic-fixture".to_vec())
            );
            assert_eq!(
                claimed_access(&service, account),
                Ok(Some(ClaimedAccess::RequireApproval))
            );
        }
        let mut listed = accounts_with_access(&service).expect("list the items");
        listed.sort_by(|left, right| left.0.cmp(&right.0));
        assert_eq!(
            listed,
            [
                (OPEN.to_owned(), ClaimedAccess::Automatic),
                ("record".to_owned(), ClaimedAccess::RequireApproval),
                ("stage".to_owned(), ClaimedAccess::RequireApproval),
                ("values".to_owned(), ClaimedAccess::RequireApproval),
            ]
        );
        write_bytes_with_access_from(&service, COPY, b"synthetic-fixture", "values")
            .expect("copy an item's approval to a new one");
        assert_eq!(
            claimed_access(&service, COPY),
            Ok(Some(ClaimedAccess::RequireApproval))
        );
        write_bytes(&service, "values", b"synthetic-change").expect("change an approved item");
        assert_eq!(
            delete(&service, "stage"),
            Ok(KeychainDeleteOutcome::Deleted)
        );
        assert!(
            matches!(
                SecurityFrameworkBackend::read_with_context(
                    &service,
                    "record",
                    non_interactive_context()
                ),
                Err(KeychainStorageError::InteractionNotAllowed)
            ),
            "the items still demand approval from a context nobody approved"
        );
        assert!(
            matches!(
                SecurityFrameworkBackend::attributes_through(
                    &service,
                    "record",
                    non_interactive_context()
                ),
                Err(KeychainStorageError::InteractionNotAllowed)
            ),
            "an item's attributes demand approval as its data does"
        );
        assert!(
            matches!(
                SecurityFrameworkBackend::accounts_through(&service, non_interactive_context()),
                Err(KeychainStorageError::InteractionNotAllowed)
            ),
            "a listing that meets an item demanding approval is refused, rather than leaving the item out"
        );

        eprint!("How many times did macOS ask? ");
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .expect("read the count from the terminal");
        assert_eq!(answer.trim(), "1", "one run asks once");
    }

    #[test]
    #[ignore = "requires a signed macOS test bundle with the shared Keychain entitlement"]
    fn native_keychain_denies_protected_project_and_stage_reads_without_user_presence() {
        assert_eq!(std::env::var("LPM_RUN_KEYCHAIN_TESTS").as_deref(), Ok("1"));
        let service = format!("dev.lpm.cli-approval.fixture.{}", rand::random::<u128>());
        struct FixtureCleanup<'a>(&'a str);
        impl Drop for FixtureCleanup<'_> {
            fn drop(&mut self) {
                for account in ["project", "stage"] {
                    let _ = delete(self.0, account);
                }
            }
        }
        let _cleanup = FixtureCleanup(&service);
        let blocked_context = || {
            ensure_local_authentication_loaded();
            let context = unsafe { objc2_local_authentication::LAContext::new() };
            unsafe { context.setInteractionNotAllowed(true) };
            let pointer = std::ptr::from_ref(&*context).cast::<std::ffi::c_void>();
            unsafe { CFType::wrap_under_get_rule(pointer) }
        };
        SecurityFrameworkBackend::add(&service, "project", b"synthetic-fixture")
            .expect("create isolated fixture");
        assert_eq!(
            SecurityFrameworkBackend::read_with_context(&service, "project", blocked_context())
                .expect("automatic access needs no approval"),
            Some(b"synthetic-fixture".to_vec())
        );
        let query = CFDictionary::from_CFType_pairs(&SecurityFrameworkBackend::identity_pairs(
            &service, "project",
        ));
        let attributes = CFDictionary::from_CFType_pairs(
            &SecurityFrameworkBackend::access_pairs(CliAccess::RequireApproval)
                .expect("create native approval"),
        );
        assert_eq!(
            unsafe {
                SecItemUpdate(
                    query.as_concrete_TypeRef(),
                    attributes.as_concrete_TypeRef(),
                )
            },
            0
        );
        assert!(matches!(
            SecurityFrameworkBackend::read_with_context(&service, "project", blocked_context()),
            Err(KeychainStorageError::InteractionNotAllowed)
        ));
        SecurityFrameworkBackend::write_with_access(
            &service,
            "stage",
            b"synthetic-fixture",
            CliAccess::RequireApproval,
            false,
        )
        .expect("stage must be protected at creation");
        assert!(matches!(
            SecurityFrameworkBackend::read_with_context(&service, "stage", blocked_context()),
            Err(KeychainStorageError::InteractionNotAllowed)
        ));
    }

    #[test]
    #[ignore = "requires a signed macOS test bundle with the shared Keychain entitlement"]
    fn native_probe_tells_protected_items_from_automatic_and_unavailable_ones() {
        assert_eq!(std::env::var("LPM_RUN_KEYCHAIN_TESTS").as_deref(), Ok("1"));
        let service = format!("dev.lpm.companion-probe.fixture.{}", rand::random::<u128>());
        struct FixtureCleanup<'a>(&'a str);
        impl Drop for FixtureCleanup<'_> {
            fn drop(&mut self) {
                for account in ["open", "automatic", "protected", "contradictory"] {
                    let _ = delete(self.0, account);
                }
            }
        }
        let _cleanup = FixtureCleanup(&service);
        SecurityFrameworkBackend::add(&service, "open", b"open").expect("open item");
        SecurityFrameworkBackend::add(&service, "automatic", b"synthetic-fixture")
            .expect("automatic item");
        SecurityFrameworkBackend::write_with_access(
            &service,
            "protected",
            b"synthetic-fixture",
            CliAccess::RequireApproval,
            false,
        )
        .expect("protected item");

        assert_eq!(
            probe(&service, "automatic", &["open"]),
            ProbeOutcome::Automatic
        );
        assert_eq!(
            probe(&service, "protected", &["open"]),
            ProbeOutcome::Protected
        );
        assert_eq!(
            probe(&service, "protected", &["missing"]),
            ProbeOutcome::Inconclusive,
            "a refusal counts as protection only when an open item reads"
        );
        assert_eq!(probe(&service, "missing", &["open"]), ProbeOutcome::Absent);
        assert_eq!(
            claimed_access(&service, "protected").expect("attributes"),
            Some(ClaimedAccess::RequireApproval)
        );
        assert_eq!(
            claimed_access(&service, "automatic").expect("attributes"),
            Some(ClaimedAccess::Automatic)
        );

        let query = CFDictionary::from_CFType_pairs(&SecurityFrameworkBackend::identity_pairs(
            &service,
            "automatic",
        ));
        let marker_only = CFDictionary::from_CFType_pairs(&[(
            unsafe { CFString::wrap_under_get_rule(kSecAttrGeneric) },
            CFData::from_buffer(APPROVAL_MARKER).into_CFType(),
        )]);
        assert_eq!(
            unsafe {
                SecItemUpdate(
                    query.as_concrete_TypeRef(),
                    marker_only.as_concrete_TypeRef(),
                )
            },
            0
        );
        assert_eq!(
            claimed_access(&service, "automatic").expect("attributes"),
            Some(ClaimedAccess::RequireApproval),
            "every Data Protection item reports an access control, so an approval marker over one that asks for nothing claims approval"
        );
        assert_eq!(
            probe(&service, "automatic", &["open"]),
            ProbeOutcome::Automatic,
            "the probe reports what the item does, not what it claims"
        );
        require_approval(&service, "automatic", &["open"]).expect("strengthen");
        assert_eq!(
            probe(&service, "automatic", &["open"]),
            ProbeOutcome::Protected
        );
        SecurityFrameworkBackend::add(&service, "contradictory", b"synthetic-fixture")
            .expect("contradictory item");
        let unknown_policy = CFDictionary::from_CFType_pairs(&[(
            unsafe { CFString::wrap_under_get_rule(kSecAttrGeneric) },
            CFData::from_buffer(b"lpm-cli-access:require-approval:v2").into_CFType(),
        )]);
        let query = CFDictionary::from_CFType_pairs(&SecurityFrameworkBackend::identity_pairs(
            &service,
            "contradictory",
        ));
        assert_eq!(
            unsafe {
                SecItemUpdate(
                    query.as_concrete_TypeRef(),
                    unknown_policy.as_concrete_TypeRef(),
                )
            },
            0
        );
        assert_eq!(
            claimed_access(&service, "contradictory").expect("attributes"),
            Some(ClaimedAccess::Contradictory),
            "a policy LPM doesn't know contradicts itself"
        );
        let accounts = accounts_with_access(&service)
            .expect("items that demand user presence never stop the listing");
        for account in ["open", "automatic", "protected", "contradictory"] {
            assert_eq!(
                accounts
                    .iter()
                    .find(|(name, _)| name == account)
                    .map(|(_, claim)| *claim),
                claimed_access(&service, account).expect("attributes"),
                "the listing reports {account}'s claim as reading its attributes does"
            );
        }
    }

    #[test]
    fn interaction_not_allowed_explains_how_to_unlock_the_data_protection_keychain() {
        let error = SecurityFrameworkBackend::map_error(
            "add",
            security_framework::base::Error::from_code(ERR_SEC_INTERACTION_NOT_ALLOWED),
        );

        assert!(matches!(error, KeychainStorageError::InteractionNotAllowed));
        assert!(error.to_string().contains("security unlock-keychain"));
    }

    #[test]
    fn shared_query_uses_the_data_protection_access_group() {
        let pairs = SecurityFrameworkBackend::identity_pairs("service", "account");
        let keys = pairs
            .iter()
            .map(|(key, _)| key.to_string())
            .collect::<Vec<_>>();
        let access_group =
            unsafe { CFString::wrap_under_get_rule(kSecAttrAccessGroup) }.to_string();
        let protected =
            unsafe { CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain) }.to_string();

        assert!(keys.contains(&access_group));
        assert!(keys.contains(&protected));
    }

    #[test]
    fn updating_values_preserves_existing_keychain_access_control() {
        let pairs = SecurityFrameworkBackend::attribute_pairs(Some(b"replacement"));
        let accessible = unsafe { CFString::wrap_under_get_rule(kSecAttrAccessible) };
        assert!(pairs.iter().all(|(key, _)| key != &accessible));
    }

    #[test]
    fn native_approval_cancellation_is_reported_without_a_fallback() {
        let error = SecurityFrameworkBackend::map_status("read", -128);
        assert!(matches!(error, KeychainStorageError::ApprovalCancelled));
        assert_eq!(
            error.to_string(),
            "env access approval was cancelled; no secrets were released"
        );
    }

    #[test]
    fn native_authentication_failure_is_reported_without_a_fallback() {
        let error = SecurityFrameworkBackend::map_status("read", -25293);
        assert!(matches!(error, KeychainStorageError::ApprovalFailed));
    }

    #[test]
    fn approval_attributes_use_native_access_control_and_the_shared_policy_marker() {
        let pairs = SecurityFrameworkBackend::access_pairs(CliAccess::RequireApproval)
            .expect("create access control");
        let control = unsafe { CFString::wrap_under_get_rule(kSecAttrAccessControl) };
        let generic = unsafe { CFString::wrap_under_get_rule(kSecAttrGeneric) };
        let accessible = unsafe { CFString::wrap_under_get_rule(kSecAttrAccessible) };
        assert!(
            pairs
                .iter()
                .any(|(key, value)| key == &control
                    && value.downcast::<SecAccessControl>().is_some())
        );
        assert!(pairs.iter().any(|(key, value)| {
            key == &generic
                && value
                    .downcast::<CFData>()
                    .is_some_and(|data| data.bytes() == APPROVAL_MARKER)
        }));
        assert!(pairs.iter().all(|(key, _)| key != &accessible));
    }

    #[test]
    fn successful_get_or_insert_add_is_read_back_once() {
        let reads = std::cell::Cell::new(0);
        let stored = std::cell::RefCell::new(None);

        let value = get_or_insert_with_backend(
            b"candidate",
            || {
                reads.set(reads.get() + 1);
                Ok(stored.borrow().clone())
            },
            |candidate| {
                *stored.borrow_mut() = Some(candidate.to_vec());
                Ok(())
            },
        )
        .expect("a verified add should succeed");

        assert_eq!(value, b"candidate");
        assert_eq!(reads.get(), 2);
    }

    #[test]
    fn duplicate_get_or_insert_returns_the_concurrent_winner() {
        let mut reads = 0;

        let value = get_or_insert_with_backend(
            b"candidate",
            || {
                reads += 1;
                Ok((reads == 2).then(|| b"winner".to_vec()))
            },
            |_| Err(KeychainStorageError::DuplicateItem),
        )
        .expect("a concurrent winner should be preserved");

        assert_eq!(value, b"winner");
        assert_eq!(reads, 2);
    }

    #[test]
    fn non_interactive_presence_only_treats_missing_entitlement_as_absent_and_fails_closed_otherwise()
     {
        assert_eq!(
            classify_item_presence_status(0, None),
            NonInteractiveKeychainPresence::Present
        );
        assert_eq!(
            classify_item_presence_status(ERR_SEC_ITEM_NOT_FOUND, None),
            NonInteractiveKeychainPresence::Absent
        );
        assert_eq!(
            classify_item_presence_status(ERR_SEC_INTERACTION_NOT_ALLOWED, None),
            NonInteractiveKeychainPresence::Present
        );
        assert_eq!(
            classify_item_presence_status(ERR_SEC_MISSING_ENTITLEMENT, None),
            NonInteractiveKeychainPresence::MissingEntitlement
        );
        assert!(matches!(
            classify_item_presence_status(
                ERR_SEC_MISSING_ENTITLEMENT,
                Some(lpm_common::platform::MacosKeychainDenial::LifecycleSandbox)
            ),
            NonInteractiveKeychainPresence::Unavailable(_)
        ));
        assert!(matches!(
            classify_item_presence_status(
                ERR_SEC_NOT_AVAILABLE,
                Some(lpm_common::platform::MacosKeychainDenial::OtherSandbox)
            ),
            NonInteractiveKeychainPresence::Unavailable(_)
        ));
        assert!(matches!(
            classify_item_presence_status(-25291, None),
            NonInteractiveKeychainPresence::Unavailable(_)
        ));

        assert_eq!(
            classify_accounts_presence_result(Ok(Vec::new())),
            NonInteractiveKeychainPresence::Absent
        );
        assert_eq!(
            classify_accounts_presence_result(Ok(vec![(
                "acct".to_owned(),
                ClaimedAccess::Automatic
            )])),
            NonInteractiveKeychainPresence::Present
        );
        assert_eq!(
            classify_accounts_presence_result(Err(KeychainStorageError::InteractionNotAllowed)),
            NonInteractiveKeychainPresence::Present
        );
        assert_eq!(
            classify_accounts_presence_result(Err(KeychainStorageError::MissingEntitlement)),
            NonInteractiveKeychainPresence::MissingEntitlement
        );
        for err in [
            KeychainStorageError::LifecycleSandboxDenied,
            KeychainStorageError::OtherSandboxDenied { code: -25291 },
            KeychainStorageError::Broker("sandbox broker denied".to_owned()),
            KeychainStorageError::Security {
                operation: "list",
                code: -25291,
            },
        ] {
            let presence = classify_accounts_presence_result(Err(err));
            assert!(
                matches!(presence, NonInteractiveKeychainPresence::Unavailable(_)),
                "expected Unavailable for sandbox/broker/security error, got: {presence:?}"
            );
            assert!(interpret_non_interactive_presence(presence).is_err());
        }

        assert!(
            interpret_non_interactive_presence(NonInteractiveKeychainPresence::Present).unwrap()
        );
        assert!(
            !interpret_non_interactive_presence(NonInteractiveKeychainPresence::Absent).unwrap()
        );
        assert!(
            !interpret_non_interactive_presence(NonInteractiveKeychainPresence::MissingEntitlement)
                .unwrap()
        );
    }
}
