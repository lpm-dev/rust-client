//! `background-download-probe <url>`: test-only binary that asks macOS's
//! background transfer service (`nsurlsessiond`) to download `url`, then
//! waits three seconds and exits. The service makes the request from its own
//! process, outside the caller's sandbox, so a test listener that sees the
//! request shows the sandbox let the hand-off through.
//!
//! Other platforms have no such service: the binary says so and exits 2.

fn main() {
    let Some(url) = std::env::args().nth(1) else {
        eprintln!("background-download-probe: usage: background-download-probe <url>");
        std::process::exit(2);
    };
    probe(&url);
}

#[cfg(target_os = "macos")]
fn probe(url: &str) {
    use std::ffi::{CString, c_char, c_void};

    type Id = *mut c_void;
    type Sel = *mut c_void;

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

    let url = CString::new(url).expect("the URL has no NUL");
    let identifier = CString::new(format!(
        "dev.lpm.sandbox.background-download-probe.{}",
        std::process::id()
    ))
    .expect("the identifier has no NUL");
    // SAFETY: see the senders above. Every object comes from Foundation and
    // is used within this function; leaking them in a short-lived probe is
    // fine.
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
        let deadline = send_seconds(class("NSDate"), "dateWithTimeIntervalSinceNow:", 3.0);
        send_object(
            send(class("NSRunLoop"), "currentRunLoop"),
            "runUntilDate:",
            deadline,
        );
    }
}

#[cfg(not(target_os = "macos"))]
fn probe(_url: &str) {
    eprintln!("background-download-probe: unsupported: macOS only");
    std::process::exit(2);
}
