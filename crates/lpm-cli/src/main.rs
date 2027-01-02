// Apple's ld notes that a debug lpm-rs's __eh_frame exceeds the 16 MB its
// compact unwind table can address, which only slows unwinding a panic. Rust
// reports linker output as a warning since 1.97; release builds stay under the
// limit and keep every linker message.
#![cfg_attr(all(target_os = "macos", debug_assertions), allow(linker_messages))]

use miette::Result;

#[cfg(all(target_os = "macos", not(feature = "dhat-heap")))]
mod macos_allocator;

// dhat heap profiling replaces the global allocator so allocation counts
// reflect the raw Rust alloc surface (not an allocator's internal pools). Build:
//   cargo build -p lpm-cli --features dhat-heap
#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

// mimalloc replaces the system allocator in non-profiling builds for Unix
// targets other than macOS and Linux GNU (comparison builds:
// `--features no-mimalloc`). macOS, Windows, and Linux GNU keep their system
// allocators: on both macOS and Linux glibc (with `M_ARENA_MAX=8`), installs
// peak 40-56% lower in RSS under the system allocator without regressing
// throughput, whereas mimalloc retains freed memory committed in its per-thread
// arenas, even with an immediate purge. Linux musl keeps mimalloc (with
// `purge_delay=0`) because musl's mallocng contends heavily across Tokio/rayon
// worker threads. On macOS large blocks bypass malloc: see `macos_allocator`.
#[cfg(all(
    unix,
    not(target_os = "macos"),
    not(all(target_os = "linux", target_env = "gnu")),
    not(feature = "dhat-heap"),
    not(feature = "no-mimalloc")
))]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(target_os = "macos", not(feature = "dhat-heap")))]
#[global_allocator]
static ALLOC: macos_allocator::SystemWithMappedLargeBlocks =
    macos_allocator::SystemWithMappedLargeBlocks;

#[cfg(any(
    all(target_os = "linux", target_env = "gnu", not(feature = "dhat-heap")),
    test
))]
fn should_skip_allocator_cgroup_probe<'a>(
    mut args: impl Iterator<Item = &'a std::ffi::OsStr>,
) -> bool {
    let _bin = args.next();
    match args.next().and_then(std::ffi::OsStr::to_str) {
        None => true,
        Some(
            "-V" | "--version" | "-h" | "--help" | "help" | "why" | "graph" | "whoami" | "config"
            | "bin" | "root" | "completions",
        ) => true,
        Some(_) => false,
    }
}

#[cfg(any(
    all(target_os = "linux", target_env = "gnu", not(feature = "dhat-heap")),
    test
))]
const fn glibc_mallopt_thresholds(low_memory: bool) -> (i32, i32, i32) {
    let mmap_threshold = 256 * 1024;
    let trim_threshold = 1024 * 1024;
    let top_pad = if low_memory { 512 * 1024 } else { 1024 * 1024 };
    (mmap_threshold, trim_threshold, top_pad)
}

/// Bound glibc's per-thread arena proliferation and disable dynamic
/// mmap/trim threshold escalation before worker threads start.
///
/// glibc defaults to `8 * nproc` arenas and dynamically raises its mmap
/// threshold up to 32 MiB after freeing a large packument buffer, trapping
/// subsequent multi-MiB decodes inside non-shrinking arenas. Fixing
/// `M_MMAP_THRESHOLD` at 256 KiB and `M_TRIM_THRESHOLD` at 1 MiB ensures
/// cross-thread packument and tarball buffers return to the OS immediately on
/// drop. `M_TOP_PAD` controls both extra top padding on arena growth and the
/// trailing padding retained when `systrim`/`heap_trim` shrinks an arena, so
/// keeping `M_TOP_PAD <= M_TRIM_THRESHOLD` (1 MiB normally, 512 KiB on
/// low-memory hosts) avoids excessive page-by-page `grow_heap` calls while
/// still allowing freed arena pages to be trimmed back to the OS. Explicit
/// `MALLOC_ARENA_MAX`, `MALLOC_MMAP_THRESHOLD_`, `MALLOC_TRIM_THRESHOLD_`, and
/// `MALLOC_TOP_PAD_` environment overrides are always honored.
#[cfg(all(target_os = "linux", target_env = "gnu", not(feature = "dhat-heap")))]
fn configure_process_allocator() {
    const ONE_GIB: u64 = 1024 * 1024 * 1024;
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().take(2).collect();
    let low_memory =
        if should_skip_allocator_cgroup_probe(raw_args.iter().map(std::ffi::OsString::as_os_str)) {
            false
        } else {
            lpm_common::resources::effective_memory_limit_bytes()
                .is_some_and(|bytes| bytes <= ONE_GIB)
        };
    let (fixed_mmap_threshold_bytes, fixed_trim_threshold_bytes, top_pad_bytes) =
        glibc_mallopt_thresholds(low_memory);

    // SAFETY: `mallopt` is called before any worker threads spawn and ignores
    // unsupported options safely.
    unsafe {
        if std::env::var_os("MALLOC_ARENA_MAX").is_none() {
            let cpus = std::thread::available_parallelism().map_or(4, usize::from);
            let arenas = if low_memory || cpus <= 4 {
                cpus.clamp(2, 4)
            } else {
                8
            } as libc::c_int;
            libc::mallopt(libc::M_ARENA_MAX, arenas);
        }
        if std::env::var_os("MALLOC_MMAP_THRESHOLD_").is_none() {
            libc::mallopt(
                libc::M_MMAP_THRESHOLD,
                fixed_mmap_threshold_bytes as libc::c_int,
            );
        }
        if std::env::var_os("MALLOC_TRIM_THRESHOLD_").is_none() {
            libc::mallopt(
                libc::M_TRIM_THRESHOLD,
                fixed_trim_threshold_bytes as libc::c_int,
            );
        }
        if std::env::var_os("MALLOC_TOP_PAD_").is_none() {
            libc::mallopt(libc::M_TOP_PAD, top_pad_bytes as libc::c_int);
        }
    }
}

/// Hint the system allocator to return freed arena pages after a large phase
/// boundary (such as dropping workspace resolution metadata caches).
#[cfg(all(target_os = "linux", target_env = "gnu", not(feature = "dhat-heap")))]
fn trim_allocator_after_phase() {
    fn trim() {
        // SAFETY: `malloc_trim(0)` is thread-safe in glibc and releases free
        // top chunks back to the OS without invalidating any live allocations.
        unsafe {
            libc::malloc_trim(0);
        }
    }
    // The trim walks every arena under its lock for a few milliseconds; on
    // the blocking pool it doesn't stall the runtime worker that dropped the
    // last of the metadata, which other tasks may be waiting on.
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => drop(runtime.spawn_blocking(trim)),
        Err(_) => trim(),
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu", not(feature = "dhat-heap"))))]
fn trim_allocator_after_phase() {}

/// Immediately return freed mimalloc pages on musl/other Unix targets unless
/// the caller explicitly overrides `MIMALLOC_PURGE_DELAY`.
#[cfg(all(
    unix,
    not(target_os = "macos"),
    not(all(target_os = "linux", target_env = "gnu")),
    not(feature = "dhat-heap"),
    not(feature = "no-mimalloc")
))]
fn configure_process_allocator() {
    if std::env::var_os("MIMALLOC_PURGE_DELAY").is_none() {
        // `mi_option_purge_delay` in mimalloc v2 (`libmimalloc-sys` 0.1.x).
        const MI_OPTION_PURGE_DELAY: libc::c_int = 15;
        unsafe extern "C" {
            fn mi_option_set_default(option: libc::c_int, value: libc::c_long);
        }
        // SAFETY: `mi_option_set_default` updates mimalloc's default option
        // before any worker threads spawn.
        unsafe {
            mi_option_set_default(MI_OPTION_PURGE_DELAY, 0);
        }
    }
}

#[cfg(not(any(
    all(target_os = "linux", target_env = "gnu", not(feature = "dhat-heap")),
    all(
        unix,
        not(target_os = "macos"),
        not(all(target_os = "linux", target_env = "gnu")),
        not(feature = "dhat-heap"),
        not(feature = "no-mimalloc")
    )
)))]
fn configure_process_allocator() {}

thread_local! {
    static IN_MASKING_PANIC_HOOK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Writes `bytes` directly to the OS stderr descriptor without acquiring
/// Rust's global `std::io::stderr()` mutex (preventing deadlocks when a
/// panicking thread holds another lock that a thread holding `stderr` awaits).
#[cfg(unix)]
fn write_raw_stderr(bytes: &[u8]) {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let ptr = bytes[offset..].as_ptr().cast::<libc::c_void>();
        let len = bytes.len() - offset;
        let written = unsafe { libc::write(libc::STDERR_FILENO, ptr, len) };
        if written > 0 {
            offset += written as usize;
        } else if written < 0
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
        {
            continue;
        } else {
            break;
        }
    }
}

#[cfg(windows)]
fn write_raw_stderr(bytes: &[u8]) {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::WriteFile;
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};

    let handle = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return;
    }
    let mut offset = 0usize;
    while offset < bytes.len() {
        let chunk = (bytes.len() - offset).min(u32::MAX as usize) as u32;
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(
                handle,
                bytes[offset..].as_ptr(),
                chunk,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || written == 0 {
            break;
        }
        offset += written as usize;
    }
}

#[cfg(not(any(unix, windows)))]
fn write_raw_stderr(bytes: &[u8]) {
    let _ = std::io::Write::write_all(&mut std::io::stderr(), bytes);
}

/// Formats and masks a panic report using a single non-blocking snapshot of
/// active secret-masking patterns (failing closed to `LOCKED_MASKER_FALLBACK`
/// if the registry lock is held).
fn format_masked_panic_parts(
    thread_name: &str,
    location: Option<&str>,
    payload: &str,
    backtrace: Option<&str>,
) -> String {
    let mut raw = match location {
        Some(loc) => format!("\nthread '{thread_name}' panicked at {loc}:\n{payload}\n"),
        None => format!("\nthread '{thread_name}' panicked:\n{payload}\n"),
    };
    match backtrace {
        Some(bt) => {
            raw.push_str("stack backtrace:\n");
            raw.push_str(bt);
            if !bt.ends_with('\n') {
                raw.push('\n');
            }
        }
        None => {
            raw.push_str(
                "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n",
            );
        }
    }
    let Some(merged) = lpm_common::secret_mask::try_active_merged_pattern_set() else {
        return format!("{}\n", lpm_common::secret_mask::LOCKED_MASKER_FALLBACK);
    };
    if merged.is_empty() {
        return raw;
    }
    lpm_common::secret_mask::mask_str(&merged, &raw).into_owned()
}

fn format_masked_panic(info: &std::panic::PanicHookInfo<'_>, backtrace: Option<&str>) -> String {
    let thread = std::thread::current();
    let thread_name = thread.name().unwrap_or("<unnamed>");
    let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
        *s
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.as_str()
    } else {
        "Box<dyn Any>"
    };
    let location = info
        .location()
        .map(|loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()));
    format_masked_panic_parts(thread_name, location.as_deref(), payload, backtrace)
}

fn install_masking_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Restore raw outer terminal mode and halt stdin forwarding before any
        // panic report prints to stderr.
        lpm_runner::child_io::restore_terminal_on_panic();
        if lpm_cli_core::is_stdout_broken_pipe_panic(info)
            || lpm_cli_core::is_stderr_broken_pipe_panic(info)
        {
            // Suppress panic output and let normal unwinding run Drop guards;
            // `run_async_main` / `main` catches the unwind and exits cleanly.
            return;
        }
        if !lpm_common::secret_mask::has_active_patterns() {
            default_hook(info);
            return;
        }
        let reentered = IN_MASKING_PANIC_HOOK.with(|flag| flag.replace(true));
        if reentered {
            write_raw_stderr(lpm_common::secret_mask::LOCKED_MASKER_FALLBACK.as_bytes());
            write_raw_stderr(b"\n");
            return;
        }
        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                IN_MASKING_PANIC_HOOK.with(|flag| flag.set(false));
            }
        }
        let _reset = ResetGuard;
        let bt = std::backtrace::Backtrace::capture();
        let bt_text =
            (bt.status() == std::backtrace::BacktraceStatus::Captured).then(|| bt.to_string());
        let rendered = format_masked_panic(info, bt_text.as_deref());
        write_raw_stderr(rendered.as_bytes());
    }));
}

#[cfg(any(all(target_os = "macos", lpm_macos_min_15), test))]
fn darwin_release_meets_macos_15_minimum(release: &str) -> bool {
    // Darwin 24.x corresponds to macOS 15 (Sequoia).
    const MIN_DARWIN_MAJOR: u32 = 24;
    release
        .split('.')
        .next()
        .and_then(|major| major.parse::<u32>().ok())
        .is_some_and(|major| major >= MIN_DARWIN_MAJOR)
}

/// Fail closed at process startup on macOS older than 15 (Sequoia) when this
/// binary was built for macOS 15+. Direct execution (including `--version`
/// probes from already-shipped `lpm self-update` binaries) bypasses
/// LaunchServices' `LSMinimumSystemVersion` check, so enforcing it here
/// prevents older installations from upgrading onto an unsupported build.
#[cfg(all(target_os = "macos", lpm_macos_min_15))]
fn enforce_macos_minimum_version() {
    let mut buf = [0u8; 64];
    let mut len = buf.len();
    // SAFETY: `kern.osrelease` is a NUL-terminated static name and `buf` is
    // zero-initialized writable storage of `len` bytes.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.osrelease".as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 {
        // Fail open if a restrictive sandbox denies `kern.osrelease` so
        // supported macOS hosts are not blocked.
        return;
    }
    let slice = &buf[..len.min(buf.len())];
    let text = match slice.iter().position(|&b| b == 0) {
        Some(nul) => std::str::from_utf8(&slice[..nul]).ok(),
        None => std::str::from_utf8(slice).ok(),
    };
    if let Some(release) = text
        && !darwin_release_meets_macos_15_minimum(release)
    {
        write_raw_stderr(b"error: LPM CLI requires macOS 15 (Sequoia) or newer.\n");
        std::process::exit(1);
    }
}

#[cfg(not(all(target_os = "macos", lpm_macos_min_15)))]
fn enforce_macos_minimum_version() {}

#[cfg(feature = "internal-test-sigstore-mock")]
fn register_release_fault_injection_hooks() {
    static HOOKS: lpm_cli_core::ReleaseFaultInjectionHooks =
        lpm_cli_core::ReleaseFaultInjectionHooks {
            abort_after_manifest_write: |write_count| {
                if std::env::var("LPM_INTERNAL_TEST_RELEASE_ABORT_AFTER_MANIFEST_WRITES")
                    .ok()
                    .and_then(|value| value.parse::<usize>().ok())
                    == Some(write_count)
                {
                    std::process::abort();
                }
            },
            abort_after_change_files: || {
                if std::env::var_os("LPM_INTERNAL_TEST_RELEASE_ABORT_AFTER_CHANGE_FILES").is_some()
                {
                    std::process::abort();
                }
            },
            abort_after_release_commit: || {
                if std::env::var_os("LPM_INTERNAL_TEST_RELEASE_ABORT_AFTER_COMMIT").is_some() {
                    std::process::abort();
                }
            },
            abort_after_git_stage: |stage| {
                if std::env::var_os("LPM_INTERNAL_TEST_VERSION_ABORT_AFTER_GIT_STAGE")
                    .is_some_and(|value| value == stage)
                {
                    std::process::abort();
                }
            },
        };
    lpm_cli_core::register_release_fault_injection_hooks(&HOOKS);
}

#[cfg(not(feature = "internal-test-sigstore-mock"))]
fn register_release_fault_injection_hooks() {}

fn main() -> Result<()> {
    enforce_macos_minimum_version();
    configure_process_allocator();
    register_release_fault_injection_hooks();
    install_masking_panic_hook();
    lpm_runner::shell::set_script_shell_lookup(|directory, expansion| {
        let read = match expansion {
            lpm_runner::shell::Expansion::Expanded => lpm_registry::NpmrcConfig::read_setting,
            lpm_runner::shell::Expansion::AsWritten => {
                lpm_registry::NpmrcConfig::setting_as_written
            }
        };
        read(
            directory,
            lpm_common::npm_home_dir().as_deref(),
            "script-shell",
        )
    });

    // dhat profiler must be the first live value because it instruments the
    // allocator for the whole process and flushes when dropped.
    #[cfg(feature = "dhat-heap")]
    let _dhat = dhat::Profiler::new_heap();

    let _mask_session = lpm_common::secret_mask::ActiveMaskSession::enter();

    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        lpm_cli_core::run_cli(trim_allocator_after_phase)
    })) {
        Ok(result) => result,
        Err(payload) if lpm_cli_core::is_stdout_broken_pipe_payload(payload.as_ref()) => {
            lpm_cli_core::cleanup_after_broken_pipe();
            Ok(())
        }
        Err(payload) if lpm_cli_core::is_stderr_broken_pipe_payload(payload.as_ref()) => {
            lpm_cli_core::cleanup_after_broken_pipe();
            std::process::exit(lpm_cli_core::stderr_broken_pipe_exit_code());
        }
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

#[cfg(test)]
mod panic_hook_tests {
    use super::*;

    #[test]
    fn panic_formatter_masks_active_secrets_in_payload_and_backtrace() {
        let secret = "panic-hook-secret-887766";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("PANIC_SECRET", secret),
        ]);
        let _guard = lpm_common::secret_mask::register_active_patterns(patterns);

        let rendered = format_masked_panic_parts(
            &format!("worker-{secret}"),
            Some("src/main.rs:42:1"),
            &format!("fatal error with {secret}"),
            Some(&format!("  0: frame with {secret}\n")),
        );
        assert!(
            !rendered.contains(secret),
            "panic formatter leaked raw secret: {rendered}"
        );
        assert!(
            rendered.contains("[hidden:PANIC_SECRET]"),
            "panic formatter must replace secret with hidden marker: {rendered}"
        );
    }

    #[test]
    fn stdout_and_stderr_broken_pipe_classifiers_stay_separate() {
        assert!(lpm_cli_core::is_stdout_broken_pipe_message(
            "failed printing to stdout: Broken pipe (os error 32)"
        ));
        assert!(!lpm_cli_core::is_stdout_broken_pipe_message(
            "failed printing to stderr: Broken pipe (os error 32)"
        ));
        assert!(lpm_cli_core::is_stderr_broken_pipe_message(
            "failed printing to stderr: Broken pipe (os error 32)"
        ));
        assert!(lpm_cli_core::is_stdout_broken_pipe_message(
            "failed printing to stdout: The pipe has been ended. (os error 109)"
        ));
        assert!(lpm_cli_core::is_stderr_broken_pipe_message(
            "failed printing to stderr: The pipe has been ended. (os error 109)"
        ));
        assert!(lpm_cli_core::is_stdout_broken_pipe_message(
            "failed printing to stdout: The pipe is being closed. (os error 232)"
        ));
        assert!(!lpm_cli_core::is_stdout_broken_pipe_message(
            "failed writing to child stdin: Broken pipe (os error 32)"
        ));
        assert!(!lpm_cli_core::is_stderr_broken_pipe_message(
            "failed writing to child stdin: Broken pipe (os error 32)"
        ));
        assert!(!lpm_cli_core::is_stdout_broken_pipe_message(
            "index out of bounds: the len is 0 but the index is 1"
        ));
        assert_ne!(lpm_cli_core::stderr_broken_pipe_exit_code(), 0);
        assert_ne!(lpm_cli_core::stderr_broken_pipe_exit_code(), 101);
    }

    #[test]
    fn fault_injection_variables_honor_internal_test_sigstore_mock_feature() {
        register_release_fault_injection_hooks();
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([(
            "LPM_INTERNAL_TEST_RELEASE_ABORT_AFTER_COMMIT",
            "1".into(),
        )]);
        let result = lpm_cli_core::ensure_fault_injection_supported();
        if cfg!(feature = "internal-test-sigstore-mock") {
            result.expect("feature builds honour fault injection");
        } else {
            let message = result.expect_err("plain builds must refuse").to_string();
            assert!(
                message.contains("LPM_INTERNAL_TEST_RELEASE_ABORT_AFTER_COMMIT"),
                "{message}"
            );
            assert!(
                message.contains("with-hermetic-workflow-cli.sh"),
                "{message}"
            );
        }
    }
}

#[cfg(test)]
mod startup_cgroup_probe_tests {
    use std::ffi::OsStr;

    use super::should_skip_allocator_cgroup_probe;

    #[test]
    fn trivial_startup_commands_skip_eager_cgroup_probes_while_install_and_run_keep_them() {
        for trivial in [
            &["lpm"][..],
            &["lpm", "--version"][..],
            &["lpm", "-V"][..],
            &["lpm", "--help"][..],
            &["lpm", "-h"][..],
            &["lpm", "help"][..],
            &["lpm", "why", "react"][..],
            &["lpm", "graph"][..],
            &["lpm", "whoami"][..],
        ] {
            assert!(
                should_skip_allocator_cgroup_probe(trivial.iter().copied().map(OsStr::new)),
                "expected trivial command to skip cgroup probe: {trivial:?}"
            );
        }
        for heavy in [
            &["lpm", "install"][..],
            &["lpm", "i"][..],
            &["lpm", "ci"][..],
            &["lpm", "run", "test"][..],
            &["lpm", "exec", "node"][..],
            &["lpm", "audit"][..],
            &["lpm", "upgrade"][..],
            &["lpm", "--cwd", "/tmp", "install"][..],
        ] {
            assert!(
                !should_skip_allocator_cgroup_probe(heavy.iter().copied().map(OsStr::new)),
                "expected non-trivial command to retain allocator cgroup probe: {heavy:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_argv_does_not_panic_in_cgroup_probe_check() {
        use std::os::unix::ffi::OsStrExt as _;
        let args = [OsStr::new("lpm"), OsStr::from_bytes(&[0xff, 0xfe])];
        let _ = should_skip_allocator_cgroup_probe(args.into_iter());
    }

    #[test]
    fn glibc_mallopt_thresholds_bound_arena_retention_and_top_pad() {
        let (mmap_hi, trim_hi, top_pad_hi) = super::glibc_mallopt_thresholds(false);
        assert_eq!(mmap_hi, 256 * 1024);
        assert_eq!(trim_hi, 1024 * 1024);
        assert_eq!(top_pad_hi, 1024 * 1024);
        assert!(top_pad_hi <= trim_hi);

        let (mmap_lo, trim_lo, top_pad_lo) = super::glibc_mallopt_thresholds(true);
        assert_eq!(mmap_lo, 256 * 1024);
        assert_eq!(trim_lo, 1024 * 1024);
        assert_eq!(top_pad_lo, 512 * 1024);
        assert!(top_pad_lo <= trim_lo);
    }
}

#[cfg(test)]
mod macos_minimum_version_tests {
    use super::darwin_release_meets_macos_15_minimum;

    #[test]
    fn darwin_release_minimum_rejects_pre_sequoia_and_accepts_sequoia_and_newer() {
        assert!(!darwin_release_meets_macos_15_minimum("20.6.0"));
        assert!(!darwin_release_meets_macos_15_minimum("23.6.0"));
        assert!(!darwin_release_meets_macos_15_minimum(""));
        assert!(!darwin_release_meets_macos_15_minimum("invalid"));
        assert!(darwin_release_meets_macos_15_minimum("24.0.0"));
        assert!(darwin_release_meets_macos_15_minimum("25.1.0"));
        assert!(darwin_release_meets_macos_15_minimum("27.2.0"));
    }
}

#[cfg(all(
    test,
    target_os = "linux",
    target_env = "gnu",
    not(feature = "dhat-heap")
))]
mod linux_gnu_allocator_tests {
    unsafe extern "C" {
        fn malloc_usable_size(ptr: *mut std::ffi::c_void) -> libc::size_t;
    }

    #[test]
    fn linux_gnu_heap_allocations_use_glibc_and_accept_arena_cap() {
        let mut allocation = Box::new([0_u8; 256]);
        // SAFETY: `allocation` was allocated by the global allocator; under
        // glibc `malloc_usable_size` returns at least the requested size.
        let usable = unsafe { malloc_usable_size(allocation.as_mut_ptr().cast()) };
        assert!(
            usable >= 256,
            "linux-gnu allocations must come from glibc malloc"
        );
        // SAFETY: `mallopt(M_ARENA_MAX, 8)` returns 1 on glibc.
        let status = unsafe { libc::mallopt(libc::M_ARENA_MAX, 8) };
        assert_eq!(status, 1);
    }
}

#[cfg(test)]
lpm_cli_test_support::before_unit_tests!(
    lpm_cli_test_support::test_env::isolate_from_user_lpm_home
);
