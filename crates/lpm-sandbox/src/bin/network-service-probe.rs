//! `network-service-probe <mode> <url>`: test-only binary that asks a macOS
//! system service to fetch `url`, waits up to three seconds, and exits. The
//! services make the request from their own process, outside the caller's
//! sandbox, so a test listener that sees the request shows the sandbox let
//! the hand-off through.
//!
//! Modes:
//! - `background-download`: a background `NSURLSession` download, run by
//!   `nsurlsessiond`.
//! - `proxy-autoconfig`: a proxy auto-configuration script fetched and run by
//!   `cfnetworkagent` (`CFNetworkExecuteProxyAutoConfigurationURL`).
//!
//! Other platforms have no such services: the binary says so and exits 2.

fn main() {
    let mut args = std::env::args().skip(1);
    let (Some(mode), Some(url)) = (args.next(), args.next()) else {
        eprintln!(
            "network-service-probe: usage: network-service-probe <background-download|proxy-autoconfig> <url>"
        );
        std::process::exit(2);
    };
    probe(&mode, &url);
}

#[cfg(target_os = "macos")]
fn probe(mode: &str, url: &str) {
    match mode {
        "background-download" => macos::background_download(url),
        "proxy-autoconfig" => macos::proxy_autoconfig(url),
        other => {
            eprintln!("network-service-probe: unknown mode {other:?}");
            std::process::exit(2);
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn probe(_mode: &str, _url: &str) {
    eprintln!("network-service-probe: unsupported: macOS only");
    std::process::exit(2);
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CString, c_char, c_void};

    type Id = *mut c_void;
    type Sel = *mut c_void;
    type CfRef = *const c_void;

    const SECONDS: f64 = 3.0;
    const UTF8: u32 = 0x0800_0100;

    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> Id;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_msgSend();
    }
    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}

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
    // SAFETY (all three senders): `objc_msgSend` is called through the exact
    // signature of the method it dispatches to, as Apple requires on arm64
    // and x86_64. Every receiver is a live Foundation object or class.
    unsafe fn send(receiver: Id, name: &str) -> Id {
        let send: unsafe extern "C" fn(Id, Sel) -> Id =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { send(receiver, selector(name)) }
    }
    unsafe fn send_object(receiver: Id, name: &str, argument: *const c_void) -> Id {
        let send: unsafe extern "C" fn(Id, Sel, *const c_void) -> Id =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { send(receiver, selector(name), argument) }
    }
    unsafe fn send_seconds(receiver: Id, name: &str, seconds: f64) -> Id {
        let send: unsafe extern "C" fn(Id, Sel, f64) -> Id =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { send(receiver, selector(name), seconds) }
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
            let session = send_object(
                class("NSURLSession"),
                "sessionWithConfiguration:",
                configuration,
            );
            let task = send_object(session, "downloadTaskWithURL:", url);
            send(task, "resume");
            let deadline = send_seconds(class("NSDate"), "dateWithTimeIntervalSinceNow:", SECONDS);
            send_object(
                send(class("NSRunLoop"), "currentRunLoop"),
                "runUntilDate:",
                deadline,
            );
        }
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
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, SECONDS, 0);
        }
    }
}
