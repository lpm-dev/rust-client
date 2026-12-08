//! `network-service-probe <mode> <argument>`: test-only binary that asks a
//! macOS system service to reach the network, or looks a service up. The
//! services make requests from their own process, outside the caller's
//! sandbox, so a test listener that sees a request shows the sandbox let the
//! hand-off through.
//!
//! Modes:
//! - `lookup <name>`: looks the Mach service up and prints the result,
//!   `kr=0` when it is reachable.
//! - `background-download <url>`: a background `NSURLSession` download, run
//!   by `nsurlsessiond`. The session gives up after five seconds and is
//!   cancelled before the probe exits, so nothing retries later.
//! - `proxy-autoconfig <url>`: a proxy auto-configuration script fetched and
//!   run by `cfnetworkagent` (`CFNetworkExecuteProxyAutoConfigurationURL`).
//!
//! After making its request, a mode prints `network-service-probe:
//! requested`, so a test can tell a refused request from a probe that never
//! ran. Other platforms have no such services: the binary says so and exits 2.

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("network-service-probe: unsupported: macOS only");
    std::process::exit(2);
}

#[cfg(target_os = "macos")]
fn main() {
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
            "network-service-probe: usage: network-service-probe <lookup|background-download|proxy-autoconfig> <argument>"
        );
        std::process::exit(2);
    };
    match mode.as_str() {
        "lookup" => macos::lookup(argument),
        "background-download" => macos::background_download(argument),
        "proxy-autoconfig" => macos::proxy_autoconfig(argument),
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

    const SECONDS: f64 = 3.0;
    const RESOURCE_TIMEOUT_SECONDS: f64 = 5.0;
    const CANCEL_DELIVERY_SECONDS: f64 = 1.0;
    const UTF8: u32 = 0x0800_0100;

    fn requested() {
        println!("network-service-probe: requested");
    }

    unsafe extern "C" {
        static bootstrap_port: u32;
        fn bootstrap_look_up(bootstrap: u32, name: *const c_char, service: *mut u32) -> i32;
    }

    pub(super) fn lookup(name: &str) {
        let name = CString::new(name).expect("service names have no NUL");
        let mut service = 0_u32;
        // SAFETY: `bootstrap_port` is libSystem's task bootstrap port, `name`
        // is NUL-terminated and `service` is a valid out-pointer.
        let result = unsafe { bootstrap_look_up(bootstrap_port, name.as_ptr(), &mut service) };
        println!("network-service-probe: lookup kr={result}");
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
        let identifier = CString::new(format!(
            "dev.lpm.sandbox.network-service-probe.{}",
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
            let task = send_object(session, "downloadTaskWithURL:", url);
            send_void(task, "resume");
            requested();
            run_for(SECONDS);
            send_void(session, "invalidateAndCancel");
            run_for(CANCEL_DELIVERY_SECONDS);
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
            CFRunLoopAddSource(run_loop, source, kCFRunLoopDefaultMode);
            requested();
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, SECONDS, 0);
        }
    }
}
