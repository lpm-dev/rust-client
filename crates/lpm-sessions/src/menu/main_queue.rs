//! Handing work from background threads to the main thread, where every
//! AppKit object lives, through the main dispatch queue the run loop drains.

use std::ffi::c_void;

#[repr(C)]
struct DispatchQueue {
    _opaque: [u8; 0],
}

unsafe extern "C" {
    static _dispatch_main_q: DispatchQueue;
    fn dispatch_async_f(
        queue: *const DispatchQueue,
        context: *mut c_void,
        work: unsafe extern "C" fn(*mut c_void),
    );
}

/// Runs `work` on the main thread once its run loop next drains the queue.
pub(super) fn run_on_main(work: impl FnOnce() + Send + 'static) {
    type Work = Box<dyn FnOnce() + Send>;

    unsafe extern "C" fn trampoline(context: *mut c_void) {
        // SAFETY: `context` is the `Box<Work>` leaked below, delivered once.
        let work = unsafe { Box::from_raw(context.cast::<Work>()) };
        work();
    }

    let work: Box<Work> = Box::new(Box::new(work));
    // SAFETY: the main queue lives for the process; the context is a leaked
    // box the trampoline reclaims exactly once.
    unsafe {
        dispatch_async_f(
            &raw const _dispatch_main_q,
            Box::into_raw(work).cast::<c_void>(),
            trampoline,
        );
    }
}
