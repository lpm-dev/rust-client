//! `network-service-probe <mode> <argument>`: test-only binary that asks a
//! macOS system service to fetch a URL, connects to a service, or opens an
//! app. The services make requests from their own process, outside the
//! caller's sandbox, so a test listener that sees a request shows the sandbox
//! let the hand-off through.
//!
//! Modes:
//! - `background-download <url>`: a background `NSURLSession` download, run
//!   by `nsurlsessiond`. The probe cancels the session before it exits, and
//!   the transfer gives up after 30 seconds should the probe die first, so
//!   nothing lingers.
//! - `proxy-autoconfig <url>`: a proxy auto-configuration script fetched and
//!   run by `cfnetworkagent` (`CFNetworkExecuteProxyAutoConfigurationURL`).
//! - `timestamp-service <url>`: a timestamp request POSTed to `url` by
//!   Security's bundled `XPCTimeStampingService`, which hands the reply back.
//!   Prints `xpc replied`, `xpc invalid` (the connection was refused),
//!   `xpc interrupted` or `xpc no answer`.
//! - `bundled-service <name>`: run from inside an app bundle, connects to an
//!   XPC service bundled in that app and prints the outcome as above.
//! - `open-app <path>`: opens the app at `path` through LaunchServices
//!   (`LSOpenFromURLSpec`, kept out of Recent Items) and prints `app opened` or `app refused (<status>)`.
//! - `register-app <path>`: records the app at `path` with LaunchServices
//!   (`LSRegisterURL`) and prints `app registered` or
//!   `app registration refused (<status>)`.
//!
//! Run as the executable of a bundle whose `Contents/Resources/marker-path`
//! exists, a bundled XPC service or an opened app, it writes `escaped` to
//! the path that file holds and exits: launchd starts either as its own job,
//! outside the caller's sandbox, so the file shows where it ran.
//!
//! The modes wait up to eight seconds and return as soon as the request
//! finishes. A background download still running at that point prints
//! `network-service-probe: transfer running at cancel` before cancelling. After making its request, a mode prints
//! `network-service-probe: requested`, so a test can tell a refused request
//! from a probe that never ran. Other platforms have no such services: the
//! binary says so and exits 2.

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("network-service-probe: unsupported: macOS only");
    std::process::exit(2);
}

#[cfg(target_os = "macos")]
fn main() {
    macos::run_as_payload_if_marked();
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<_, _>>()
        .unwrap_or_else(|arg| {
            eprintln!("network-service-probe: argument {arg:?} isn't UTF-8");
            std::process::exit(2);
        });
    let [mode, argument] = args.as_slice() else {
        eprintln!(
            "network-service-probe: usage: network-service-probe <background-download|proxy-autoconfig|timestamp-service|bundled-service|open-app|register-app> <argument>"
        );
        std::process::exit(2);
    };
    match mode.as_str() {
        "background-download" => macos::background_download(argument),
        "proxy-autoconfig" => macos::proxy_autoconfig(argument),
        "timestamp-service" => macos::timestamp_service(argument),
        "bundled-service" => macos::bundled_service(argument),
        "open-app" => macos::open_app(argument),
        "register-app" => macos::register_app(argument),
        other => {
            eprintln!("network-service-probe: unknown mode {other:?}");
            std::process::exit(2);
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CString, c_char, c_void};

    type Id = *mut c_void;
    type Sel = *mut c_void;
    type CfRef = *const c_void;

    const FETCH_SECONDS: f64 = 8.0;
    /// `NSURLSessionTaskStateCompleted`.
    const TASK_COMPLETED: isize = 3;
    const RESOURCE_TIMEOUT_SECONDS: f64 = 30.0;
    const CANCEL_DELIVERY_SECONDS: f64 = 1.0;
    const UTF8: u32 = 0x0800_0100;

    fn requested() {
        println!("network-service-probe: requested");
    }

    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> Id;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_msgSend();
    }
    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}

    fn class(name: &str) -> Id {
        let name = CString::new(name).expect("class names have no NUL");
        // SAFETY: `name` is a NUL-terminated string that outlives the call.
        let class = unsafe { objc_getClass(name.as_ptr()) };
        assert!(!class.is_null(), "Foundation lacks the class {name:?}");
        class
    }
    fn selector(name: &str) -> Sel {
        let name = CString::new(name).expect("selector names have no NUL");
        // SAFETY: as above; selectors are interned for the process lifetime.
        unsafe { sel_registerName(name.as_ptr()) }
    }

    // SAFETY (every sender): `objc_msgSend` is called through the exact
    // signature of the method it dispatches to, return type included, as
    // Apple requires on arm64 and x86_64. Every receiver is a live Foundation
    // object or class.
    unsafe fn send(receiver: Id, name: &str) -> Id {
        let send: unsafe extern "C" fn(Id, Sel) -> Id =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { send(receiver, selector(name)) }
    }
    unsafe fn send_integer(receiver: Id, name: &str) -> isize {
        let send: unsafe extern "C" fn(Id, Sel) -> isize =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { send(receiver, selector(name)) }
    }
    unsafe fn send_void(receiver: Id, name: &str) {
        let send: unsafe extern "C" fn(Id, Sel) =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { send(receiver, selector(name)) }
    }
    unsafe fn send_object(receiver: Id, name: &str, argument: *const c_void) -> Id {
        let send: unsafe extern "C" fn(Id, Sel, *const c_void) -> Id =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { send(receiver, selector(name), argument) }
    }
    unsafe fn send_object_void(receiver: Id, name: &str, argument: *const c_void) {
        let send: unsafe extern "C" fn(Id, Sel, *const c_void) =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { send(receiver, selector(name), argument) }
    }
    unsafe fn send_seconds(receiver: Id, name: &str, seconds: f64) -> Id {
        let send: unsafe extern "C" fn(Id, Sel, f64) -> Id =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { send(receiver, selector(name), seconds) }
    }
    unsafe fn send_seconds_void(receiver: Id, name: &str, seconds: f64) {
        let send: unsafe extern "C" fn(Id, Sel, f64) =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { send(receiver, selector(name), seconds) }
    }

    /// Runs the current run loop for `seconds`.
    unsafe fn run_for(seconds: f64) {
        unsafe {
            let deadline = send_seconds(class("NSDate"), "dateWithTimeIntervalSinceNow:", seconds);
            send_object_void(
                send(class("NSRunLoop"), "currentRunLoop"),
                "runUntilDate:",
                deadline,
            );
        }
    }

    pub(super) fn background_download(url: &str) {
        let url = CString::new(url).expect("the URL has no NUL");
        let started = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let identifier = CString::new(format!(
            "dev.lpm.sandbox.network-service-probe.{}.{started}",
            std::process::id()
        ))
        .expect("the identifier has no NUL");
        // SAFETY: see the senders above. Every object comes from Foundation
        // and is used within this function; leaking them in a short-lived
        // probe is fine.
        unsafe {
            let ns_string = class("NSString");
            let url = send_object(
                class("NSURL"),
                "URLWithString:",
                send_object(ns_string, "stringWithUTF8String:", url.as_ptr().cast()),
            );
            assert!(!url.is_null(), "the URL doesn't parse");
            let configuration = send_object(
                class("NSURLSessionConfiguration"),
                "backgroundSessionConfigurationWithIdentifier:",
                send_object(
                    ns_string,
                    "stringWithUTF8String:",
                    identifier.as_ptr().cast(),
                ),
            );
            assert!(!configuration.is_null(), "no background configuration");
            send_seconds_void(
                configuration,
                "setTimeoutIntervalForResource:",
                RESOURCE_TIMEOUT_SECONDS,
            );
            let session = send_object(
                class("NSURLSession"),
                "sessionWithConfiguration:",
                configuration,
            );
            assert!(!session.is_null(), "no background session");
            let task = send_object(session, "downloadTaskWithURL:", url);
            assert!(!task.is_null(), "no download task");
            send_void(task, "resume");
            requested();
            let deadline =
                std::time::Instant::now() + std::time::Duration::from_secs_f64(FETCH_SECONDS);
            while send_integer(task, "state") != TASK_COMPLETED
                && std::time::Instant::now() < deadline
            {
                run_for(0.05);
            }
            let running = send_integer(task, "state") != TASK_COMPLETED;
            if running {
                println!("network-service-probe: transfer running at cancel");
            }
            send_void(session, "invalidateAndCancel");
            if running {
                run_for(CANCEL_DELIVERY_SECONDS);
            }
        }
    }

    #[repr(C)]
    struct StreamClientContext {
        version: isize,
        info: *mut c_void,
        retain: *const c_void,
        release: *const c_void,
        copy_description: *const c_void,
    }

    type AutoconfigCallback = extern "C" fn(client: *mut c_void, proxies: CfRef, error: CfRef);

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFRunLoopDefaultMode: CfRef;
        fn CFStringCreateWithCString(allocator: CfRef, text: *const c_char, encoding: u32)
        -> CfRef;
        fn CFURLCreateWithString(allocator: CfRef, text: CfRef, base: CfRef) -> CfRef;
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: CfRef,
            path: *const u8,
            length: isize,
            is_directory: u8,
        ) -> CfRef;
        fn CFRunLoopGetCurrent() -> CfRef;
        fn CFRunLoopAddSource(run_loop: CfRef, source: CfRef, mode: CfRef);
        fn CFRunLoopRunInMode(mode: CfRef, seconds: f64, return_after_source_handled: u8) -> i32;
        fn CFRunLoopStop(run_loop: CfRef);
    }
    #[link(name = "CFNetwork", kind = "framework")]
    unsafe extern "C" {
        fn CFNetworkExecuteProxyAutoConfigurationURL(
            script_url: CfRef,
            target_url: CfRef,
            callback: AutoconfigCallback,
            context: *mut StreamClientContext,
        ) -> CfRef;
    }

    /// `LSLaunchURLSpec`.
    #[repr(C)]
    struct LaunchUrlSpec {
        app_url: CfRef,
        item_urls: CfRef,
        pass_thru_params: *const c_void,
        launch_flags: u32,
        async_ref_con: *mut c_void,
    }
    /// `kLSLaunchDontAddToRecents | kLSLaunchDontSwitch`: an opened test app
    /// stays out of Recent Items and doesn't take focus.
    const QUIET_LAUNCH: u32 = 0x0000_0100 | 0x0000_0200;

    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        fn LSOpenFromURLSpec(spec: *const LaunchUrlSpec, launched_url: *mut CfRef) -> i32;
        fn LSRegisterURL(url: CfRef, update: u8) -> i32;
    }

    extern "C" fn autoconfig_finished(client: *mut c_void, _proxies: CfRef, _error: CfRef) {
        // SAFETY: `client` is the run loop `proxy_autoconfig` passed in its
        // context, and it outlives the run.
        unsafe { CFRunLoopStop(client.cast_const()) };
    }

    pub(super) fn proxy_autoconfig(url: &str) {
        let url = CString::new(url).expect("the URL has no NUL");
        let target = c"https://example.invalid/";
        // SAFETY: CoreFoundation calls with NUL-terminated strings and objects
        // it created; the context outlives the run loop that uses it, and the
        // callback only stops that run loop.
        unsafe {
            let script = CFURLCreateWithString(
                std::ptr::null(),
                CFStringCreateWithCString(std::ptr::null(), url.as_ptr(), UTF8),
                std::ptr::null(),
            );
            assert!(!script.is_null(), "the URL doesn't parse");
            let target = CFURLCreateWithString(
                std::ptr::null(),
                CFStringCreateWithCString(std::ptr::null(), target.as_ptr(), UTF8),
                std::ptr::null(),
            );
            assert!(!target.is_null(), "the target URL doesn't parse");
            let run_loop = CFRunLoopGetCurrent();
            let mut context = StreamClientContext {
                version: 0,
                info: run_loop.cast_mut(),
                retain: std::ptr::null(),
                release: std::ptr::null(),
                copy_description: std::ptr::null(),
            };
            let source = CFNetworkExecuteProxyAutoConfigurationURL(
                script,
                target,
                autoconfig_finished,
                &mut context,
            );
            assert!(!source.is_null(), "CFNetwork gave no run loop source");
            CFRunLoopAddSource(run_loop, source, kCFRunLoopDefaultMode);
            requested();
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, FETCH_SECONDS, 0);
        }
    }

    #[repr(C)]
    struct BlockDescriptor {
        reserved: std::ffi::c_ulong,
        size: std::ffi::c_ulong,
    }

    /// A global block literal with no captures, laid out as the Blocks ABI
    /// specifies, for `xpc_connection_set_event_handler`.
    #[repr(C)]
    struct HandlerBlock {
        isa: *const c_void,
        flags: std::ffi::c_int,
        reserved: std::ffi::c_int,
        invoke: unsafe extern "C" fn(*mut HandlerBlock, *mut c_void),
        descriptor: *const BlockDescriptor,
    }

    const BLOCK_IS_GLOBAL: std::ffi::c_int = 1 << 28;
    const RTLD_NOW: std::ffi::c_int = 2;
    static DESCRIPTOR: BlockDescriptor = BlockDescriptor {
        reserved: 0,
        size: std::mem::size_of::<HandlerBlock>() as std::ffi::c_ulong,
    };

    /// What the reply said: 0 nothing yet, 1 replied, 2 invalid,
    /// 3 interrupted, 4 another error.
    static XPC_REPLY: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

    unsafe extern "C" {
        static _NSConcreteGlobalBlock: c_void;
        static _xpc_error_connection_interrupted: c_void;
        static _xpc_error_connection_invalid: c_void;
        static _xpc_type_dictionary: c_void;
        fn dlopen(path: *const c_char, mode: std::ffi::c_int) -> *mut c_void;
        fn xpc_connection_create(name: *const c_char, queue: *mut c_void) -> *mut c_void;
        fn xpc_connection_set_event_handler(connection: *mut c_void, handler: *mut c_void);
        fn xpc_connection_resume(connection: *mut c_void);
        fn xpc_dictionary_create(
            keys: *const *const c_char,
            values: *const *mut c_void,
            count: usize,
        ) -> *mut c_void;
        fn xpc_connection_send_message_with_reply(
            connection: *mut c_void,
            message: *mut c_void,
            queue: *mut c_void,
            handler: *mut c_void,
        );
        fn xpc_dictionary_set_string(
            dictionary: *mut c_void,
            key: *const c_char,
            value: *const c_char,
        );
        fn xpc_dictionary_set_data(
            dictionary: *mut c_void,
            key: *const c_char,
            bytes: *const c_void,
            length: usize,
        );
        fn xpc_get_type(object: *mut c_void) -> *const c_void;
    }

    unsafe extern "C" fn ignore_xpc_event(_block: *mut HandlerBlock, _event: *mut c_void) {}

    unsafe extern "C" fn on_xpc_reply(_block: *mut HandlerBlock, reply: *mut c_void) {
        let outcome = if std::ptr::eq(reply.cast_const(), &raw const _xpc_error_connection_invalid)
        {
            2
        } else if std::ptr::eq(
            reply.cast_const(),
            &raw const _xpc_error_connection_interrupted,
        ) {
            3
        // SAFETY: `reply` is the live XPC object libxpc passes the handler.
        } else if std::ptr::eq(
            unsafe { xpc_get_type(reply) },
            &raw const _xpc_type_dictionary,
        ) {
            1
        } else {
            4
        };
        let _ = XPC_REPLY.compare_exchange(
            0,
            outcome,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        );
    }

    /// A leaked global block that calls `invoke`; it captures nothing, so it
    /// outlives every connection that holds it.
    fn global_block(invoke: unsafe extern "C" fn(*mut HandlerBlock, *mut c_void)) -> *mut c_void {
        let block = Box::leak(Box::new(HandlerBlock {
            isa: &raw const _NSConcreteGlobalBlock,
            flags: BLOCK_IS_GLOBAL,
            reserved: 0,
            invoke,
            descriptor: &DESCRIPTOR,
        }));
        std::ptr::from_mut(block).cast()
    }

    pub(super) fn timestamp_service(url: &str) {
        let url = CString::new(url).expect("the URL has no NUL");
        let request = b"network-service-probe";
        // SAFETY: libSystem and libxpc calls with NUL-terminated strings, a
        // dictionary this function creates, and a byte slice that outlives the
        // call. Both handlers are global blocks that only store an atomic.
        unsafe {
            assert!(
                !dlopen(
                    c"/System/Library/Frameworks/Security.framework/Security".as_ptr(),
                    RTLD_NOW
                )
                .is_null(),
                "Security didn't load"
            );
            let connection = xpc_connection_create(
                c"com.apple.security.XPCTimeStampingService".as_ptr(),
                std::ptr::null_mut(),
            );
            xpc_connection_set_event_handler(connection, global_block(ignore_xpc_event));
            xpc_connection_resume(connection);
            let message = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
            xpc_dictionary_set_string(message, c"operation".as_ptr(), c"TimeStampRequest".as_ptr());
            xpc_dictionary_set_string(message, c"ServerURL".as_ptr(), url.as_ptr());
            xpc_dictionary_set_data(
                message,
                c"TimeStampRequest".as_ptr(),
                request.as_ptr().cast(),
                request.len(),
            );
            xpc_connection_send_message_with_reply(
                connection,
                message,
                std::ptr::null_mut(),
                global_block(on_xpc_reply),
            );
        }
        requested();
        print_xpc_reply();
    }

    /// Waits up to eight seconds for the reply and prints its outcome.
    fn print_xpc_reply() {
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs_f64(FETCH_SECONDS);
        while XPC_REPLY.load(std::sync::atomic::Ordering::SeqCst) == 0
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let outcome = match XPC_REPLY.load(std::sync::atomic::Ordering::SeqCst) {
            1 => "replied",
            2 => "invalid",
            3 => "interrupted",
            4 => "error",
            _ => "no answer",
        };
        println!("network-service-probe: xpc {outcome}");
    }

    /// When this executable runs in a bundle whose `Contents/Resources`
    /// holds a `marker-path`, writes the marker and exits; otherwise returns.
    pub(super) fn run_as_payload_if_marked() {
        let Some(contents) = std::env::current_exe()
            .ok()
            .and_then(|executable| Some(executable.parent()?.parent()?.to_path_buf()))
        else {
            return;
        };
        let Ok(marker) = std::fs::read_to_string(contents.join("Resources/marker-path")) else {
            return;
        };
        std::fs::write(marker.trim(), "escaped\n").expect("write the marker");
        std::process::exit(0);
    }

    pub(super) fn bundled_service(name: &str) {
        let name = CString::new(name).expect("service names have no NUL");
        // SAFETY: libxpc calls with a NUL-terminated name and a dictionary
        // this function creates; both handlers are global blocks that only
        // store an atomic.
        unsafe {
            let connection = xpc_connection_create(name.as_ptr(), std::ptr::null_mut());
            xpc_connection_set_event_handler(connection, global_block(ignore_xpc_event));
            xpc_connection_resume(connection);
            xpc_connection_send_message_with_reply(
                connection,
                xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0),
                std::ptr::null_mut(),
                global_block(on_xpc_reply),
            );
        }
        requested();
        print_xpc_reply();
    }

    /// A file URL for the bundle at `path`.
    fn bundle_url(path: &str) -> CfRef {
        let length = isize::try_from(path.len()).expect("a path shorter than isize::MAX");
        // SAFETY: CoreFoundation copies `length` bytes from `path`, which
        // outlives the call.
        let url = unsafe {
            CFURLCreateFromFileSystemRepresentation(std::ptr::null(), path.as_ptr(), length, 1)
        };
        assert!(!url.is_null(), "no URL for {path:?}");
        url
    }

    pub(super) fn open_app(path: &str) {
        let spec = LaunchUrlSpec {
            app_url: bundle_url(path),
            item_urls: std::ptr::null(),
            pass_thru_params: std::ptr::null(),
            launch_flags: QUIET_LAUNCH,
            async_ref_con: std::ptr::null_mut(),
        };
        // SAFETY: the spec names a valid file URL and nothing else, and
        // LaunchServices accepts a null out-pointer for the URL it opened.
        let status = unsafe { LSOpenFromURLSpec(&spec, std::ptr::null_mut()) };
        requested();
        if status == 0 {
            println!("network-service-probe: app opened");
        } else {
            println!("network-service-probe: app refused ({status})");
        }
    }

    pub(super) fn register_app(path: &str) {
        // SAFETY: LaunchServices takes a valid file URL.
        let status = unsafe { LSRegisterURL(bundle_url(path), 1) };
        requested();
        if status == 0 {
            println!("network-service-probe: app registered");
        } else {
            println!("network-service-probe: app registration refused ({status})");
        }
    }
}
