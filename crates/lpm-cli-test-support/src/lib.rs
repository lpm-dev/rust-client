pub mod test_env;
pub mod test_tracing;

/// Run `$init` in this crate's unit-test binary before its first test, so a
/// test that sets up no isolation of its own is still isolated. Invoke it
/// under `#[cfg(test)]`.
#[macro_export]
macro_rules! before_unit_tests {
    ($init:expr) => {
        const _: () = {
            extern "C" fn run() {
                $init();
            }
            // SAFETY: each section is the platform's list of functions to call
            // before `main`, and `RUN` is one such `extern "C" fn()`.
            #[used]
            #[cfg_attr(
                target_vendor = "apple",
                unsafe(link_section = "__DATA,__mod_init_func")
            )]
            #[cfg_attr(windows, unsafe(link_section = ".CRT$XCU"))]
            #[cfg_attr(
                not(any(target_vendor = "apple", windows)),
                unsafe(link_section = ".init_array")
            )]
            static RUN: extern "C" fn() = run;
        };
    };
}

#[cfg(test)]
before_unit_tests!(test_env::isolate_from_user_lpm_home);
