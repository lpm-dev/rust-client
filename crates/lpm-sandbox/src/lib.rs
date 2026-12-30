//! Filesystem-scoped sandbox for LPM post-install script execution.
//!
//! Filesystem-write containment launched with Seatbelt on macOS and
//! landlock V1 on Linux. Outbound network denial was added on top.
//!
//! ## Network-denial scope
//!
//! There is a **platform asymmetry** to be honest about:
//!
//! - **macOS** — Seatbelt's `(deny default)` covers every socket
//!   family / type. Dropping `(allow network*)` denies TCP, UDP,
//!   raw sockets, AF_PACKET, AF_NETLINK, DNS — everything outbound.
//!   Full outbound network denial.
//! - **Linux landlock V4 + seccomp-bpf** — two layered kernel
//!   mechanisms. Landlock V4
//!   (`AccessNet::from_all(V4)`) denies outbound TCP (`BindTcp` +
//!   `ConnectTcp`). On top of that, a seccomp-bpf filter denies
//!   direct `socket(AF_INET|AF_INET6, SOCK_DGRAM|SOCK_RAW)`,
//!   `socket(AF_PACKET, …)`, and `socket(AF_NETLINK, …)` —
//!   closing the UDP / raw / L2 / routing-probe gap landlock V4
//!   leaves open. **AF_UNIX / AF_LOCAL stay allowed at the
//!   seccomp layer** so legitimate install-time IPC (node-ipc,
//!   husky's hook protocol, npm daemon communication) keeps
//!   working — that's the honest carve-out from full macOS
//!   parity. It also reaches local daemons that start processes on
//!   request, such as the systemd user manager or a Docker socket the
//!   user may use, and those processes run outside the sandbox. Resolver-mediated DNS remains host-dependent: glibc
//!   NSS may route through AF_UNIX (allowed) or fall through to
//!   TCP port 53 (caught by landlock, not seccomp).
//!
//! [`SandboxPosture::Strict`] documents this asymmetry at the
//! trait-doc level, and `lpm doctor` reports it on every Linux
//! run so users see what's actually enforced rather than
//! claiming full network denial.
//!
//! [`lpm-security`](../lpm_security/index.html) stays policy-only.
//!
//! The crate is intentionally narrow. Callers build a [`SandboxedCommand`]
//! (a platform-neutral description of the process they want to run),
//! obtain a [`Sandbox`] from [`new_for_platform`] (or
//! [`new_for_platform_with_options`] when the caller wants to thread
//! the `[sandbox] allow-degraded` knob through), then call
//! [`Sandbox::spawn`]. The backend decides how to apply containment:
//! macOS routes the spawn through `sandbox-exec`, and Linux installs a
//! landlock ruleset via `pre_exec` in the forked child.
//!
//! ## Backend coverage
//!
//! | Platform | [`SandboxMode::Enforce`] | [`SandboxMode::LogOnly`] | [`SandboxMode::Disabled`] |
//! |----------|--------------------------|---------------------------|----------------------------|
//! | macOS    | Seatbelt (`sandbox-exec`), `(deny default)` + narrow allows; **full outbound network denied**, no loopback exemption — every socket family / type covered. | Seatbelt w/ `(allow (with report) default)` fallback | [`NoopSandbox`] |
//! | Linux    | landlock V4 (kernel 6.7+) + seccomp-bpf layered together — filesystem + **outbound TCP** (landlock: BindTcp + ConnectTcp) + **direct UDP / raw / AF_PACKET / AF_NETLINK** (seccomp: `socket(2)` deny matrix). AF_UNIX intentionally allowed for legitimate IPC; resolver-mediated DNS remains host-dependent (NSS via AF_UNIX or TCP fallback). Kernels < 6.7 return [`SandboxError::KernelTooOld`] by default; explicit opt-in via `[sandbox] allow-degraded = true` falls back to V1 filesystem-only (no socket deny matrix either) with a one-line stderr warning per install. Every posture also installs the seccomp filters that keep descendants in their process group, deny `io_uring` and refuse terminal input injection. | [`SandboxError::ModeNotSupportedOnPlatform`] — no native observe-only | [`NoopSandbox`] |
//! | Windows  | AppContainer, set up by the `lpm-sandbox-helper.exe` companion binary, + Job Object for kill-tree. Filesystem-write containment with per-invocation DACL grants; strict mode also denies outbound network (no network capability). Without the helper, construction refuses with [`SandboxError::HelperMissing`]. | [`SandboxError::ModeNotSupportedOnPlatform`] — AppContainer has no native observe-only | [`NoopSandbox`] |
//!
//! [`SandboxMode::Disabled`] always succeeds with a [`NoopSandbox`]:
//! the `--no-sandbox` escape hatch must be reachable from every
//! platform, including Windows.
//!
//! ## Posture
//!
//! [`Sandbox::posture`] reports whether the constructed backend
//! enforces the full contract ([`SandboxPosture::Strict`])
//! or has fallen back to filesystem-only on a kernel that can't
//! support network denial ([`SandboxPosture::Degraded`]). The install
//! pipeline uses this to emit the per-install structured stderr
//! warning exactly once when the user has opted into the degraded
//! posture via `[sandbox] allow-degraded = true`.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
mod seatbelt;

#[cfg(target_os = "macos")]
mod seatbelt_tree;

#[cfg(target_os = "linux")]
mod linux;

// seccomp-bpf filter for the socket(2) deny matrix
// (UDP / raw / AF_PACKET / AF_NETLINK). Layered on top of the
// landlock V4 ruleset in [`linux`]'s `pre_exec` closure when the
// posture is Strict. Exercised by the `socket-probe` test bin
// (`src/bin/socket-probe.rs`) and the `sandbox_udp_denial`
// workflow test.
#[cfg(target_os = "linux")]
mod seccomp;

// Per-process resource limits (RLIMIT_NPROC / NOFILE / CPU) wired
// into the Unix backends' `pre_exec` closures. Defense-in-depth
// against fork-bomb / fd-exhaustion / CPU-spinner DoS from a
// lifecycle script. macOS + Linux only.
#[cfg(unix)]
mod rlimits;

// Windows process-tree tracking (Job Objects) for
// [`spawn_tracked_command`] and the timeout-kill path.
#[cfg(target_os = "windows")]
mod windows;

// argv contract for the `lpm-sandbox-helper.exe`
// helper. Cross-platform parser so the unit tests run on every CI
// runner; the helper binary itself is Windows-only. The module gates
// internally on `cfg(any(target_os = "windows", test))` — see its
// crate-doc preamble.
pub mod helper_protocol;

pub mod helper_log;

pub mod output_wait;

pub mod process_tree;

// AppContainer launcher invoked from
// `lpm-sandbox-helper.exe` on Windows. The Win32 surface (SID,
// DACL, STARTUPINFOEXW, Job Object) is reachable only on Windows;
// the module gates internally on `cfg(target_os = "windows")`.
#[cfg(target_os = "windows")]
pub mod helper_appcontainer;

// Parent-side AppContainer backend (lives in `lpm.exe`, drives the
// helper binary). The Windows backend the factory below returns.
#[cfg(target_os = "windows")]
mod windows_appcontainer;

// Rule description is platform-neutral so macOS CI + developer-host
// test runs exercise it without a Linux kernel. The module is gated
// on `target_os = "linux"` for production builds (where `linux.rs`
// consumes it) and on `test` for any test build (so the rules unit
// tests run on the macOS developer host). Non-Linux production
// builds don't compile this module at all.
//
// excluded from Windows test builds. The
// rule fixtures use hard-coded POSIX paths (`/home/u/...`, `/tmp`,
// `/dev/null`, …) that aren't absolute on Windows, so on a Windows
// test host they'd surface as InvalidSpec rejections — pure noise
// for a Linux-only consumer. The Windows backend has its own
// allow-set rendering (`crate::windows_appcontainer::writable_allow_set`)
// and its own tests.
#[cfg(any(target_os = "linux", all(test, not(target_os = "windows"))))]
mod landlock_rules;
#[cfg(any(target_os = "linux", all(test, unix)))]
mod mount_aliases;

// posture-decision helper. Pure (string in, decision out),
// platform-neutral so the macOS-host unit tests exercise the same
// table that the Linux backend uses in production. Compiles under
// the same gate as `landlock_rules`: Linux production, plus any
// `test` build so the strict-vs-degraded table is testable on every
// developer's machine without spinning up a Linux VM. Non-Linux
// production builds skip the module — they have no consumer.
//
// the Windows backend has its own posture decision
// (`crate::windows_appcontainer::decide_appcontainer_posture`), so this
// Linux-shaped one stays gated off on Windows builds. Same
// rationale as `landlock_rules` above.
#[cfg(any(target_os = "linux", all(test, not(target_os = "windows"))))]
mod posture_decision;

mod project_reads;
// Shared secret-file path catalog consumed by the Seatbelt
// (macOS) deny renderer, Linux bind-mount overlay enumerator, and
// Windows AppContainer DACL-deny enumerator. Single source of truth
// makes drift a type-system error.
#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "windows",
    all(test, not(target_os = "windows"))
))]
mod secret_paths;
#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "windows",
    all(test, not(target_os = "windows"))
))]
mod workspace_folders;
// The walk that grants a workspace folder's readable paths, for the
// backends that can't subtract from a grant. Seatbelt denies by the shape
// of a path instead, so macOS builds it for its tests only.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
mod workspace_reads;
#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "windows",
    all(test, not(target_os = "windows"))
))]
pub use workspace_folders::read_root_is_withheld;

/// Whether the folder `dir` is, or lies inside, a directory a workspace
/// folder walk withholds by name, below `names_checked_below`. A target
/// without a sandbox walks no workspace folder, so nothing is withheld.
#[cfg(not(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "windows",
    all(test, not(target_os = "windows"))
)))]
pub fn read_root_is_withheld(
    _dir: &std::path::Path,
    _names_checked_below: &std::path::Path,
) -> bool {
    false
}

// Shared project-secret enumerator plus the Linux bind-mount overlay.
// Windows production consumes only `enumerate_project_secrets`; the
// mount implementation remains Linux-gated inside the module.
#[cfg(any(
    target_os = "linux",
    target_os = "windows",
    all(test, not(target_os = "windows"))
))]
mod linux_secret_overlay;

#[cfg(any(windows, test))]
mod windows_command_line;

pub mod config;

/// The command that shows, as they happen, the accesses a log-only
/// (`--sandbox-log`) run reports on macOS, started in another terminal
/// before the run: recent macOS versions don't keep these reports for
/// `log show`. macOS lets only administrator accounts stream the log; a
/// standard account's runs show in an administrator's stream. It names
/// `/usr/bin/log` because zsh, the default shell, has a `log` builtin of its
/// own.
pub const MACOS_SANDBOX_REPORT_STREAM: &str =
    "/usr/bin/log stream --style compact --predicate 'senderImagePath CONTAINS \"Sandbox\"'";

#[cfg(test)]
mod report_stream_tests {
    use super::MACOS_SANDBOX_REPORT_STREAM;

    #[test]
    fn the_report_command_streams_the_sandbox_reports_with_macoss_log_tool() {
        assert_eq!(
            MACOS_SANDBOX_REPORT_STREAM,
            r#"/usr/bin/log stream --style compact --predicate 'senderImagePath CONTAINS "Sandbox"'"#
        );
    }

    /// Users paste the command into zsh, the default shell, or sh: it must
    /// parse in both as one command with a single-quoted predicate.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_report_command_parses_in_zsh_and_sh() {
        for shell in ["/bin/zsh", "/bin/sh"] {
            let parsed = std::process::Command::new(shell)
                .args(["-n", "-c", MACOS_SANDBOX_REPORT_STREAM])
                .output()
                .unwrap();
            assert!(
                parsed.status.success(),
                "{shell}: {}",
                String::from_utf8_lossy(&parsed.stderr)
            );
        }
    }
}
pub use config::{load_sandbox_read_allow, load_sandbox_write_dirs, resolve_sandbox_read_allow};
#[cfg(any(target_os = "linux", test))]
fn status_has_cap_sys_admin(status: &str) -> bool {
    const CAP_SYS_ADMIN_BIT: u64 = 1u64 << 21;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:")
            && let Ok(mask) = u64::from_str_radix(rest.trim(), 16)
        {
            return (mask & CAP_SYS_ADMIN_BIT) != 0;
        }
    }
    false
}

/// Returns `true` on Linux when unprivileged user namespaces appear blocked by
/// sysctl, AppArmor (`apparmor_restrict_unprivileged_userns`), or a seccomp
/// filter (such as default Docker containers), so callers can avoid adding
/// optional unrelated directories that contain secret files.
pub fn linux_user_namespaces_likely_blocked() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(sysctl) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
            && sysctl.trim() == "0"
        {
            return true;
        }
        let status = std::fs::read_to_string("/proc/self/status").ok();
        // SAFETY: geteuid() is always safe to call and has no preconditions.
        let has_root_sys_admin = unsafe { libc::geteuid() == 0 }
            && status.as_deref().is_some_and(status_has_cap_sys_admin);
        if !has_root_sys_admin
            && let Ok(apparmor) =
                std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            && apparmor.trim() == "1"
        {
            return true;
        }
        if let Some(status) = status {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Seccomp:")
                    && rest.trim() == "2"
                {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(test)]
mod userns_status_tests {
    use super::status_has_cap_sys_admin;

    #[test]
    fn cap_eff_parser_distinguishes_cap_sys_admin_from_unprivileged_root() {
        assert!(status_has_cap_sys_admin("CapEff:\t000001ffffffffff\n"));
        assert!(status_has_cap_sys_admin("CapEff:\t0000000000200000\n"));
        assert!(!status_has_cap_sys_admin("CapEff:\t00000000a80425fb\n"));
        assert!(!status_has_cap_sys_admin("Seccomp:\t0\n"));
    }
}

/// Returns `true` on Linux if `dir` contains any secret files that would
/// require a bind-mount overlay (failing closed on scan errors).
pub fn directory_contains_secret_files(dir: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_secret_overlay::enumerate_project_secrets(dir, &[])
            .map_or(true, |secrets| !secrets.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        false
    }
}

pub use project_reads::project_reads;

/// Inputs the sandbox backend needs to render its containment profile
/// for a single post-install script invocation.
///
/// All paths are absolute. The sandbox variable interpolation set
/// (`{store}`, `{pkg}`, `{version}`, `{project}`, `{home}`, `{tmpdir}`)
/// maps 1:1 onto the fields below; [`extra_write_dirs`] widens the
/// writable set per `package.json > lpm > scripts > sandboxWriteDirs`.
///
/// [`extra_write_dirs`]: SandboxSpec::extra_write_dirs
#[derive(Debug, Clone)]
pub struct SandboxSpec {
    /// `{store}/{pkg}@{version}` — the package's own content-addressable
    /// store directory. The primary writable root for lifecycle scripts.
    pub package_dir: PathBuf,
    /// Absolute path to the project root (the directory containing
    /// `package.json`). Readable broadly; writable under narrow subpaths:
    /// in `node_modules` only the generated client of a hoisted
    /// `@prisma/client` ([`hoisted_prisma_client_dir`]), and in `.lpm` only
    /// the running package's own layout directory
    /// ([`package_layout_write_dir`]).
    pub project_dir: PathBuf,
    /// Package identity for profile interpolation + denial messages.
    /// e.g. `"prisma"` or `"@napi-rs/canvas"`.
    pub package_name: String,
    /// Package version string, e.g. `"5.22.0"`. Paired with
    /// [`package_name`](Self::package_name) for `{pkg}@{version}`.
    pub package_version: String,
    /// The LPM content-addressable store root (`~/.lpm/store`). Readable
    /// broadly so scripts can cross-reference their own hoisted deps.
    pub store_root: PathBuf,
    /// `$HOME`. Used to expand `$HOME/.cache`, `$HOME/.node-gyp`,
    /// `$HOME/.npm` in the sandbox writable set and `$HOME/.nvm/versions`
    /// in the read set.
    pub home_dir: PathBuf,
    /// `$TMPDIR`. Per-user temp on macOS, typically `/tmp` on Linux.
    /// `/tmp` itself is already in the writable set.
    pub tmpdir: PathBuf,
    /// Extra writable subpaths from `package.json > lpm > scripts >
    /// sandboxWriteDirs`. The loader stores canonical/effective paths
    /// after containment and filesystem-indirection validation.
    pub extra_write_dirs: Vec<PathBuf>,
    /// Project-relative paths the user has explicitly opted in for
    /// lifecycle-script reads despite matching the built-in secret-file
    /// deny list (e.g. `.env`, `*.pem`, `.aws/`). Resolved to absolute
    /// project-rooted paths by the loader. The sandbox backends omit
    /// the deny rule / bind-mount for any path in this list.
    ///
    /// Empty by default. Populated from `package.json > lpm > scripts >
    /// sandboxReadAllow` (per-project) and `~/.lpm/config.toml >
    /// [sandbox] script-read-allow` (per-user). Same precedence and
    /// validation shape as [`extra_write_dirs`](Self::extra_write_dirs):
    /// every entry must canonicalize inside `project_dir`, traversal
    /// (`..`) and absolute paths outside the project are rejected by
    /// the loader.
    pub secret_read_allow: Vec<PathBuf>,
    /// Validated installed dependency directories and lifecycle tool shims.
    /// Internal callers supply these read-only roots after resolving the package graph.
    pub dependency_read_dirs: Vec<PathBuf>,
    /// The store folders that hold installed packages, one entry per package
    /// (`<store>/v2/links`, `<store>/v3/links`), resolved. When a backend
    /// can't list every dependency folder, it may grant the ones of these
    /// that hold dependency folders instead; nothing else is ever widened.
    pub dependency_package_roots: Vec<PathBuf>,
    /// The links a script resolves on its way to the dependencies it reads,
    /// absolute: each dependency's link in its dependent's store entry, and
    /// the link of a linked folder's store entry. Node takes the real path
    /// of every module it loads, which stats each link and reads where it
    /// leads. The Windows backend lets the script do that on these links
    /// and on nothing they lead to. Seatbelt lets a script stat anything
    /// and Landlock doesn't govern it, so the other backends ignore them.
    pub dependency_links: Vec<PathBuf>,
    /// Workspace folders the script's dependencies link to (workspace
    /// members, or the root), which hold the user's files rather than store
    /// content. The script reads each folder's own files only: not the
    /// secret catalog's files and directories at any depth (`.env`,
    /// `.npmrc`, `.ssh`, `*.pem`, …, without regard to case) unless
    /// [`secret_read_allow`](Self::secret_read_allow) names them, not any
    /// `.git` or project state, not build caches (`.turbo`, `.next` and the
    /// like at any depth; `target`, `coverage`, `.cache` and `.yarn` at the
    /// folder's top), and not the projects nested in it that any folder's
    /// [`excluded`](WorkspaceReadDir::excluded) names. Installed packages
    /// under a folder's `node_modules` are read whole. What the script reads
    /// for another reason stays readable inside a folder: its own project,
    /// its package and dependency directories, and a folder granted inside
    /// another, which is read by its own rules. A project the user approved
    /// reading in full ([`read_project_full`](Self::read_project_full)) is
    /// read in full wherever it sits.
    pub workspace_read_dirs: Vec<WorkspaceReadDir>,
    /// Folders outside the project that scripts read as source code, such
    /// as the workspace members a published package depends on. Each is
    /// readable, and the secret files the project's own are refused by are
    /// refused in each, whether or not the project is fully readable.
    pub source_read_dirs: Vec<PathBuf>,
    /// Unix-domain sockets outside the script's own writable directories
    /// that it may connect to, such as the SSH agent's when an approved
    /// `passEnv` hands the script `SSH_AUTH_SOCK`. On macOS, with the network
    /// allowed, every other socket outside those directories is refused,
    /// save the system resolver's and syslog's, and an entry that resolves
    /// through a link in a directory scripts can write is left out. Linux
    /// can't gate a socket connect by path before landlock ABI 9, and on
    /// Windows the AppContainer's file access already decides which socket
    /// files a script may open, so both ignore the list.
    pub unix_socket_connect_allow: Vec<PathBuf>,
    /// Allow all project files, including secrets, after explicit capability approval.
    pub read_project_full: bool,
}

/// A workspace folder a lifecycle script reads (see
/// [`SandboxSpec::workspace_read_dirs`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkspaceReadDir {
    /// The folder, absolute.
    pub dir: PathBuf,
    /// The workspace projects nested in the folder that the script doesn't
    /// read, absolute.
    pub excluded: Vec<PathBuf>,
    /// The ancestor of `dir`, absolute, below which no component of `dir`
    /// may be a name the walk withholds (see [`read_root_is_withheld`]):
    /// the project tree's root for a folder inside it, the folder's common
    /// ancestor with the tree for one outside it, and a workspace project's
    /// own folder, whose name is its package's.
    pub names_checked_below: PathBuf,
}

/// Caller-tunable knobs the sandbox factory consumes alongside
/// [`SandboxSpec`] and [`SandboxMode`]. introduces this
/// struct so the install layer can thread the
/// `[sandbox] allow-degraded` config knob through to the Linux
/// backend without changing every call site that doesn't need it.
///
/// New fields land here with `Default` semantics matching the strict
/// (most-secure) interpretation — callers who do not set them
/// explicitly inherit the conservative posture.
#[derive(Debug, Clone, Default)]
pub struct SandboxOptions {
    /// opt-in escape hatch for the Linux backend on
    /// kernels older than 6.7 (the landlock V4 floor). When `false`
    /// (the default), kernels < 6.7 surface
    /// [`SandboxError::KernelTooOld`] with `required: "6.7"` and the
    /// lifecycle script does not run. When `true`, the backend falls
    /// back to landlock V1 (filesystem-only) and the install
    /// pipeline emits a one-line structured stderr warning naming
    /// the active ABI + missing dimension. macOS ignores the flag
    /// (its backend has no degraded mode — Seatbelt enforces both
    /// filesystem and network in the same profile).
    ///
    /// This knob is only consulted when `deny_outbound_network = true`
    /// (strict mode). When network denial is off, the V1 floor is
    /// always usable on any landlock-capable kernel and there is no
    /// "degraded" state to fall back to — the backend just behaves
    /// in filesystem-only mode (filesystem + env containment).
    pub allow_degraded: bool,

    /// Whether the constructed sandbox should deny outbound network
    /// from inside the lifecycle script.
    ///
    /// When `false` (the default), the sandbox enforces only
    /// filesystem-write containment + env scrubbing. Outbound
    /// network is allowed. This is the shape
    /// most real-world scripted packages need
    /// (sharp/prisma/puppeteer/`@lpm-registry/cli`/etc. all download
    /// prebuilts or browser engines during postinstall).
    ///
    /// When `true`, the sandbox additionally denies outbound
    /// network — TCP `connect(2)` and `bind(2)` on Linux landlock
    /// V4, all socket families via Seatbelt's `(deny default)` on
    /// macOS. This is the "paranoid / CI / enterprise" path the
    /// user opts into via `--strict-sandbox` (or its alias
    /// `--paranoid`), `[sandbox] mode = "strict"` in
    /// `~/.lpm/config.toml` / `./lpm.toml`, or
    /// `LPM_STRICT_SANDBOX=1` in the env.
    ///
    /// Participates in the sandbox CLI / config / env precedence chain.
    pub deny_outbound_network: bool,

    /// Restrict persistent writes to the package directory and the supplied
    /// temporary directory. This is used only while producing a reusable
    /// lifecycle-build artifact; normal lifecycle execution keeps the broader
    /// compatibility write set.
    pub build_cache_isolation: bool,

    /// Acknowledge `setpgid(0, 0)` without moving a Linux compiler child out of
    /// the supervised process group. SwiftPM requires this call to succeed;
    /// its entire process tree must remain reachable by the inspection deadline.
    /// Other process-group and session changes remain denied.
    #[cfg(target_os = "linux")]
    pub virtualize_self_process_group: bool,

    /// The selected Apple developer directory, Xcode's or the Command Line
    /// Tools', which the sandbox lets the script read and run compilers from.
    /// Callers must discover this through the system toolchain, not package
    /// data.
    #[cfg(target_os = "macos")]
    pub apple_developer_dir: Option<PathBuf>,

    /// With an Xcode `apple_developer_dir`, also let the script read the whole
    /// bundle and run any program in its developer directory, as `/usr/bin`'s
    /// `make`, `python3` and `git` need, and `xcrun`, which asks `xcodebuild`
    /// where each tool is. Without it only Xcode's compilers run, which is
    /// all Swift manifest inspection needs.
    #[cfg(target_os = "macos")]
    pub apple_build_tools: bool,
}

impl SandboxOptions {
    /// Build a [`SandboxOptions`] with `allow_degraded` set to the
    /// supplied value. Symmetric helper for call sites that read the
    /// config knob and want a one-line constructor.
    pub fn with_allow_degraded(allow_degraded: bool) -> Self {
        Self {
            allow_degraded,
            ..Self::default()
        }
    }

    /// Build a [`SandboxOptions`] with `deny_outbound_network` set
    /// to the supplied value. Used by the install pipeline after
    /// resolving the `--strict-sandbox` / `[sandbox] mode` /
    /// `LPM_STRICT_SANDBOX` precedence chain.
    pub fn with_deny_outbound_network(deny_outbound_network: bool) -> Self {
        Self {
            deny_outbound_network,
            ..Self::default()
        }
    }
}

/// Which dimensions the constructed sandbox actually enforces.
/// Returned from [`Sandbox::posture`] so the install pipeline + the
/// `lpm doctor` surface can show the user's effective security
/// shape and emit the per-install structured warning exactly when
/// the user is on a fallback path.
///
/// [`SandboxPosture::Default`] distinguishes "user picked the
/// relaxed mode" from "user picked strict but kernel forced a
/// fallback" ([`SandboxPosture::Degraded`]). Both have the same
/// runtime semantics (filesystem-only); the distinction matters
/// for doctor / warning text + telemetry classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxPosture {
    /// rework default: filesystem-write containment +
    /// env scrubbing. Outbound network **allowed** — the user
    /// picked the relaxed mode, either by accepting the default or
    /// by explicit `[sandbox] mode = "default"`.
    ///
    /// No per-install warning is emitted because this is a chosen
    /// state, not a fallback.
    Default,
    /// strict posture: filesystem-write containment +
    /// outbound network denial. Reached when the user opts into
    /// strict mode (`--strict-sandbox` / `--paranoid` /
    /// `[sandbox] mode = "strict"` / `LPM_STRICT_SANDBOX=1`).
    ///
    /// **Network-denial coverage is platform-asymmetric.** Strict
    /// means:
    ///
    /// - **macOS Seatbelt** — full outbound network denial. Every
    ///   socket family / type (TCP, UDP, raw, AF_PACKET,
    ///   AF_NETLINK, DNS, AF_UNIX) goes to the deny path under
    ///   the `(deny default)` rule.
    /// - **Linux landlock V4 + seccomp-bpf** — two
    ///   layered kernel mechanisms. Landlock V4
    ///   (`AccessNet::from_all`) denies TCP `BindTcp` /
    ///   `ConnectTcp`. The pre_exec closure ALSO installs a
    ///   seccomp filter that denies direct
    ///   `socket(AF_INET|AF_INET6, SOCK_DGRAM|SOCK_RAW)`,
    ///   `socket(AF_PACKET, ...)`, and
    ///   `socket(AF_NETLINK, ...)`. **AF_UNIX is intentionally
    ///   allowed at the seccomp layer** for legitimate IPC needs
    ///   (node-ipc, husky hooks, npm daemon comms) — an honest
    ///   carve-out from full macOS parity. Resolver-mediated DNS
    ///   remains host-dependent (NSS via AF_UNIX or TCP
    ///   fallback).
    ///
    /// `lpm doctor` surfaces this asymmetry on every run so users
    /// see the real platform coverage rather than the aspirational
    /// one. The runtime gates
    /// `tests/workflows/tests/sandbox_network_denial.rs` (TCP) and
    /// `tests/workflows/tests/sandbox_udp_denial.rs` (UDP / raw /
    /// AF_PACKET / AF_NETLINK) pin the contract.
    Strict,
    /// Filesystem containment is active, but network denial is not.
    /// Linux landlock backend on kernels < 6.7 with the user's
    /// opt-in to degraded posture. The `kernel` field carries the
    /// detected kernel version for surfacing in the structured
    /// per-install warning + `lpm doctor`; `missing` names the
    /// dropped dimension (currently always `"network-containment"`
    /// — the field is structured so future fallbacks can name
    /// additional missing pieces without a wire-format break).
    Degraded {
        /// Detected kernel version string, e.g. `"5.15.0-1063-aws"`.
        kernel: String,
        /// Active landlock ABI level, e.g. `"v1"`. Lower-case so
        /// the doctor / warning lines have a uniform spelling.
        abi: &'static str,
        /// Comma-separated names of the dimensions that are NOT
        /// enforced in this posture. Currently only
        /// `"network-containment"` — kept as a string for forward
        /// compatibility.
        missing: &'static str,
    },
    /// No containment applied (e.g. [`NoopSandbox`] for the
    /// `--no-sandbox` escape hatch, or platforms without a backend).
    /// Posture-aware UI surfaces this as "containment off" rather
    /// than conflating with strict.
    Disabled,
}

impl SandboxPosture {
    /// Render the per-install structured stderr warning
    /// line for this posture, or `None` if no warning is required.
    ///
    /// Returns `Some(...)` only for [`SandboxPosture::Degraded`] —
    /// the strict posture is honest by default and needs no
    /// per-install reminder, the disabled posture is already
    /// surfaced by the `--no-sandbox` CLI banner.
    ///
    /// Format is grep-stable so log scrapers can parse it
    /// mechanically:
    ///
    /// ```text
    /// warning: sandbox.degraded: kernel=<kernel> abi=<abi> missing=<missing> policy=allow-degraded
    /// ```
    pub fn degraded_warning_line(&self) -> Option<String> {
        match self {
            SandboxPosture::Degraded {
                kernel,
                abi,
                missing,
            } => Some(format!(
                "warning: sandbox.degraded: kernel={kernel} abi={abi} missing={missing} policy=allow-degraded"
            )),
            SandboxPosture::Default | SandboxPosture::Strict | SandboxPosture::Disabled => None,
        }
    }
}

/// How the sandbox applies containment for a given spawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SandboxMode {
    /// Default. OS-level block on any access outside the allow-set.
    /// The only mode that raises the security floor.
    Enforce,
    /// Diagnostic-only. Emits structured trace events for would-be
    /// denials but does not block. **Not authoritative** — never
    /// substitutes for [`Enforce`](Self::Enforce). Intended for
    /// compat debugging via `--sandbox-log`.
    LogOnly,
    /// No containment. Used only by the `--no-sandbox` escape hatch.
    /// Emits a loud CLI banner at the call site (not this crate's
    /// responsibility).
    Disabled,
}

/// How a child's stdio should be wired. Superset subset of
/// [`std::process::Stdio`] variants the sandbox knows how to map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxStdio {
    /// Inherit the parent's file descriptor.
    Inherit,
    /// Capture into a pipe the caller can read.
    Piped,
    /// Discard.
    Null,
}

impl From<SandboxStdio> for std::process::Stdio {
    fn from(s: SandboxStdio) -> Self {
        match s {
            SandboxStdio::Inherit => std::process::Stdio::inherit(),
            SandboxStdio::Piped => std::process::Stdio::piped(),
            SandboxStdio::Null => std::process::Stdio::null(),
        }
    }
}

/// Platform-neutral description of a process the sandbox should spawn.
///
/// Sandbox-specific wrapping (e.g. prepending `sandbox-exec -p <profile>`
/// on macOS, installing a `pre_exec` hook on Linux) happens inside the
/// [`Sandbox`] backend at spawn time. Callers never construct a
/// [`std::process::Command`] directly.
#[derive(Debug)]
pub struct SandboxedCommand {
    /// The program to execute, e.g. `"sh"` for lifecycle scripts.
    pub program: OsString,
    /// Arguments to the program, e.g. `["-c", "node install.js"]`.
    pub args: Vec<OsString>,
    /// Explicit environment. [`env_clear`](Self::env_clear) controls
    /// whether this fully replaces the parent env.
    pub envs: Vec<(OsString, OsString)>,
    /// If `true`, the parent's environment is cleared before [`envs`](Self::envs)
    /// is applied. Matches [`std::process::Command::env_clear`].
    pub env_clear: bool,
    /// Working directory for the child. [`None`] inherits the parent's.
    pub current_dir: Option<PathBuf>,
    /// Retained working directory for Unix children, selected before spawn.
    #[cfg(unix)]
    pub current_dir_file: Option<std::sync::Arc<std::fs::File>>,
    /// Wiring for the child's stdout.
    pub stdout: SandboxStdio,
    /// Wiring for the child's stderr.
    pub stderr: SandboxStdio,
    /// Wiring for the child's stdin.
    pub stdin: SandboxStdio,
}

impl SandboxedCommand {
    /// Build a minimal command — program + args only.
    ///
    /// Output streams default to [`SandboxStdio::Null`] so callers cannot
    /// accidentally inherit raw terminal stdout/stderr; callers that want to
    /// observe output must opt into [`SandboxStdio::Piped`] explicitly.
    pub fn new(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            envs: Vec::new(),
            env_clear: false,
            current_dir: None,
            #[cfg(unix)]
            current_dir_file: None,
            stdout: SandboxStdio::Null,
            stderr: SandboxStdio::Null,
            stdin: SandboxStdio::Inherit,
        }
    }

    /// Append a single argument.
    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Replace the environment (setting [`env_clear`](Self::env_clear))
    /// with the given key/value pairs.
    pub fn envs_cleared<K, V, I>(mut self, envs: I) -> Self
    where
        K: Into<OsString>,
        V: Into<OsString>,
        I: IntoIterator<Item = (K, V)>,
    {
        self.env_clear = true;
        self.envs.clear();
        for (k, v) in envs {
            self.envs.push((k.into(), v.into()));
        }
        self
    }

    /// Set the child's working directory.
    pub fn current_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.current_dir = Some(dir.into());
        self
    }
    /// Bind a Unix child's working directory to an already-open directory.
    #[cfg(unix)]
    pub fn current_dir_from_file(mut self, directory: std::fs::File) -> Self {
        self.current_dir_file = Some(std::sync::Arc::new(directory));
        self
    }

    fn configure_current_dir(&self, command: &mut std::process::Command) {
        #[cfg(unix)]
        if let Some(directory) = &self.current_dir_file {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::process::CommandExt as _;
            let directory = std::sync::Arc::clone(directory);
            // SAFETY: the closure owns the live descriptor; fchdir is async-signal-safe.
            unsafe {
                command.pre_exec(move || {
                    if libc::fchdir(directory.as_raw_fd()) == 0 {
                        Ok(())
                    } else {
                        Err(std::io::Error::last_os_error())
                    }
                });
            }
            return;
        }
        if let Some(path) = &self.current_dir {
            command.current_dir(path);
        }
    }
}

/// Structured reasons a sandbox operation can fail. Every variant
/// carries enough information for the CLI to surface an actionable
/// denial line.
#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    /// The current platform has no sandbox backend: anything other than
    /// macOS, Linux and Windows. [`remediation`] is the user-facing
    /// next-step string.
    ///
    /// [`remediation`]: SandboxError::UnsupportedPlatform::remediation
    #[error("sandbox unavailable on {platform} — {remediation}")]
    UnsupportedPlatform {
        /// Lowercase platform identifier (`"windows"`, `"freebsd"`, …).
        platform: String,
        /// User-facing next-step. Directs to the escape hatch or the
        /// deferral as appropriate.
        remediation: String,
    },

    /// On Windows, `lpm-sandbox-helper.exe`, which runs lifecycle scripts
    /// in an AppContainer, isn't where lpm looks for it: the file
    /// `LPM_SANDBOX_HELPER` names, then the running executable's
    /// directory. Lifecycle scripts don't run without it.
    #[error("{}", helper_missing_message(searched))]
    HelperMissing {
        /// Where lpm looked: the file `LPM_SANDBOX_HELPER` named when it
        /// was set, then the one beside the running executable when that
        /// directory is known.
        searched: Vec<PathBuf>,
    },

    /// On Windows, `LPM_SANDBOX_HELPER` names the helper by a relative
    /// path, which would resolve against whatever directory lpm runs in,
    /// such as a cloned repository's, and start a file from there outside
    /// the sandbox.
    #[error(
        "LPM_SANDBOX_HELPER is {}, which isn't an absolute path, so it would name a file in \
         whatever directory lpm runs in. Set it to the absolute path of lpm-sandbox-helper.exe, \
         or unset it to use the helper beside lpm",
        value.display()
    )]
    HelperOverrideNotAbsolute {
        /// The value `LPM_SANDBOX_HELPER` holds.
        value: PathBuf,
    },

    /// Linux kernel is older than the landlock ABI level the sandbox
    /// needs. Emitted by the Linux backend; symmetric with
    /// [`UnsupportedPlatform`](Self::UnsupportedPlatform) in its
    /// refuse-to-run stance.
    #[error(
        "Linux kernel too old for landlock sandbox (detected {detected}, need {required}) — \
		 {remediation}"
    )]
    KernelTooOld {
        /// `uname -r` output or parsed equivalent.
        detected: String,
        /// Minimum kernel version the backend requires, e.g. `"5.13"`.
        required: String,
        /// User-facing next-step.
        remediation: String,
    },

    /// Linux kernel version meets the minimum floor, but the Landlock LSM
    /// probe failed (disabled in the kernel, unavailable under emulation,
    /// or restricted by the runtime environment).
    #[error(
        "Linux Landlock sandbox is unavailable on kernel {detected} (requires Landlock ABI for {required}+) — \
         {remediation}"
    )]
    LandlockUnavailable {
        /// `uname -r` output or parsed equivalent.
        detected: String,
        /// Minimum kernel version corresponding to the probed Landlock ABI, e.g. `"5.13"` or `"6.7"`.
        required: String,
        /// User-facing next-step.
        remediation: String,
    },

    /// The backend for this platform exists, but the requested
    /// [`SandboxMode`] has no implementation on this platform.
    /// Linux LogOnly hits this — landlock has no native observe-only
    /// primitive, so the honest answer is "reject the mode" rather
    /// than pseudo-mode it.
    ///
    /// Distinct from [`UnsupportedPlatform`](Self::UnsupportedPlatform)
    /// (the whole platform lacks a backend) so callers + tests can
    /// distinguish "no containment here" from "no diagnostic mode
    /// here, but Enforce works fine."
    #[error("sandbox mode {mode:?} is not supported on {platform} — {remediation}")]
    ModeNotSupportedOnPlatform {
        /// Lowercase platform identifier (`"linux"`, `"windows"`, …).
        platform: String,
        /// The offending mode — usually [`SandboxMode::LogOnly`] on
        /// Linux.
        mode: SandboxMode,
        /// User-facing next-step. Names the interim workaround
        /// (typically `--no-sandbox` — rework collapsed
        /// the legacy `--unsafe-full-env` partner) so users aren't
        /// stuck guessing.
        remediation: String,
    },

    /// Profile synthesis or ruleset construction failed before spawn.
    /// Carries the backend-specific reason so denial lines remain
    /// actionable (e.g. "invalid path in sandboxWriteDirs: …").
    #[error("failed to render sandbox profile: {reason}")]
    ProfileRenderFailed {
        /// Backend-specific failure detail.
        reason: String,
    },

    /// The child process failed to spawn. Distinct from a sandbox-rule
    /// denial — typically means `sandbox-exec` or the target program
    /// isn't on `$PATH`, or a syscall (clone/fork/exec) failed.
    #[error("failed to spawn sandboxed child: {reason}")]
    SpawnFailed {
        /// `std::io::Error` message or equivalent.
        reason: String,
    },

    /// Revoking what a package's Windows AppContainer identity was granted,
    /// and deleting its profile, failed.
    #[error(
        "couldn't remove the sandbox access {package}'s scripts had in {}: {reason}",
        project.display()
    )]
    IdentityCleanupFailed {
        /// The project the identity belongs to.
        project: PathBuf,
        /// The package whose scripts ran in it.
        package: String,
        /// What the helper or the filesystem reported.
        reason: String,
    },

    /// Caller provided a [`SandboxSpec`] the backend can't use, e.g.
    /// a relative `package_dir` or empty `package_name`.
    #[error("invalid sandbox spec: {reason}")]
    InvalidSpec {
        /// Which field violated what invariant.
        reason: String,
    },

    /// The LPM home lies in a home directory every sandboxed script can
    /// reach, so a script could read or rewrite the package store, the local
    /// CA key and file-backed credentials.
    #[error(
        "LPM_HOME {} is inside ~/{grant}, which lifecycle scripts can reach, so a script \
         could read or rewrite LPM's store, local CA key and credentials. Move LPM_HOME out \
         of ~/.cache, ~/.node-gyp, ~/.npm and ~/.nvm/versions.",
        lpm_home.display()
    )]
    LpmHomeReachable {
        /// The LPM home, resolved.
        lpm_home: PathBuf,
        /// The home directory it lies in, such as `.cache`.
        grant: &'static str,
    },
}

/// Trait every platform backend implements.
///
/// Object-safe so callers hold `Box<dyn Sandbox>`. [`spawn`] owns the
/// entire OS-level process creation so backends can insert their
/// wrapper program (macOS) or `pre_exec` hook (Linux) without leaking
/// mechanism into the call site.
///
/// [`spawn`]: Sandbox::spawn
pub trait Sandbox: Send + Sync {
    /// Spawn the given command under this sandbox. Returns a running
    /// [`std::process::Child`] on success.
    fn spawn(&self, cmd: SandboxedCommand) -> Result<std::process::Child, SandboxError>;

    /// Short identifier for logs and denial messages: `"seatbelt"`,
    /// `"landlock"`, `"noop"`.
    fn backend_name(&self) -> &'static str;

    /// The [`SandboxMode`] this instance was constructed for. Callers
    /// use this to gate diagnostic-mode-only UI (e.g. `--sandbox-log`
    /// banners) without reaching into backend-specific state.
    fn mode(&self) -> SandboxMode;

    /// Which dimensions this instance actually enforces.
    ///
    /// Backends must override this — there is no meaningful default.
    /// Seatbelt + landlock decide based on `deny_outbound_network`
    /// (and on Linux, on the kernel-version probe result for
    /// strict-with-fallback shapes). `NoopSandbox` returns
    /// [`SandboxPosture::Disabled`].
    ///
    /// Install-pipeline callers query this once after the pre-probe
    /// and emit [`SandboxPosture::degraded_warning_line`] when the
    /// returned posture is `Degraded`. Posture is constant for the
    /// lifetime of the sandbox instance — the probe runs once at
    /// construction.
    fn posture(&self) -> SandboxPosture;
}

/// Returns a sandbox for the current platform + mode with the
/// default [`SandboxOptions`] (`allow_degraded = false`).
///
/// Dispatch is `cfg`-gated: each platform arm pulls only its own backend
/// module, and non-supported platforms return
/// [`SandboxError::UnsupportedPlatform`] directly without compiling
/// platform-specific code they don't have.
///
/// [`SandboxMode::Disabled`] always succeeds with a [`NoopSandbox`]
/// regardless of platform — the `--no-sandbox` escape hatch must
/// work everywhere, including Windows.
///
/// Callers that need to thread the `[sandbox] allow-degraded` knob
/// through (install pipeline, doctor) use
/// [`new_for_platform_with_options`] instead.
pub fn new_for_platform(
    spec: SandboxSpec,
    mode: SandboxMode,
) -> Result<Box<dyn Sandbox>, SandboxError> {
    new_for_platform_with_options(spec, mode, SandboxOptions::default())
}

/// as [`new_for_platform`] but accepts a
/// [`SandboxOptions`] so callers can opt into the degraded posture
/// on kernels that don't support landlock V4.
///
/// Production call sites that have read the user's
/// `[sandbox] allow-degraded` config (install / rebuild) go through
/// this entry point; backend tests and the doctor probe that don't
/// need to opt into degradation keep using [`new_for_platform`].
pub fn new_for_platform_with_options(
    spec: SandboxSpec,
    mode: SandboxMode,
    options: SandboxOptions,
) -> Result<Box<dyn Sandbox>, SandboxError> {
    if matches!(mode, SandboxMode::Disabled) {
        return Ok(Box::new(NoopSandbox { spec, mode }));
    }

    validate_spec(&spec)?;
    config::validate_project_state_boundary(&spec, options.build_cache_isolation)?;
    config::validate_lpm_home_outside_script_grants(&spec, options.build_cache_isolation)?;
    prepare_package_write_dirs(&spec, options.build_cache_isolation)?;
    platform_backend(spec, mode, options)
}

#[cfg(target_os = "macos")]
fn platform_backend(
    spec: SandboxSpec,
    mode: SandboxMode,
    options: SandboxOptions,
) -> Result<Box<dyn Sandbox>, SandboxError> {
    // macOS Seatbelt has a single posture — when
    // `deny_outbound_network` is set, the profile drops
    // `(allow network*)` and the opening `(deny default)` covers
    // every socket family unconditionally. `allow_degraded` is
    // meaningless on macOS (Seatbelt is either fully active or
    // off — no fallback ABI shape) and we deliberately ignore it.
    Ok(Box::new(macos::SeatbeltSandbox::new(spec, mode, options)?))
}

#[cfg(target_os = "linux")]
fn platform_backend(
    spec: SandboxSpec,
    mode: SandboxMode,
    options: SandboxOptions,
) -> Result<Box<dyn Sandbox>, SandboxError> {
    Ok(Box::new(linux::LandlockSandbox::new(spec, mode, options)?))
}

#[cfg(target_os = "windows")]
fn platform_backend(
    spec: SandboxSpec,
    mode: SandboxMode,
    options: SandboxOptions,
) -> Result<Box<dyn Sandbox>, SandboxError> {
    Ok(Box::new(windows_appcontainer::AppContainerSandbox::new(
        spec, mode, options,
    )?))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn platform_backend(
    _spec: SandboxSpec,
    _mode: SandboxMode,
    _options: SandboxOptions,
) -> Result<Box<dyn Sandbox>, SandboxError> {
    Err(SandboxError::UnsupportedPlatform {
        platform: std::env::consts::OS.to_string(),
        remediation: unsupported_remediation(std::env::consts::OS),
    })
}

/// The directory in the project's `.lpm` that holds the running package in
/// a v1 layout, which its scripts may write beside the package: its wrapper
/// in the isolated layout, `wrappers/<id>/`, whose `node_modules/` holds the
/// package and what it generates there, or its entry in the hoisted
/// layout's `hoisted/nested/`. Other packages' directories there stay
/// read-only: their files can be hardlinks into the shared store.
pub(crate) fn package_layout_write_dir(project_dir: &Path, package_dir: &Path) -> Option<PathBuf> {
    use std::path::Component;

    let [wrappers, nested] = lpm_common::project_package_dirs(project_dir);
    let normal = |component: Option<Component<'_>>| match component {
        Some(Component::Normal(name)) => Some(name.to_os_string()),
        _ => None,
    };
    if let Ok(rest) = package_dir.strip_prefix(&wrappers) {
        return Some(wrappers.join(normal(rest.components().next())?));
    }
    let rest = package_dir.strip_prefix(&nested).ok()?;
    let mut components = rest.components();
    let first = normal(components.next())?;
    let entry = nested.join(&first);
    if first.to_string_lossy().starts_with('@') {
        return Some(entry.join(normal(components.next())?));
    }
    Some(entry)
}

/// Where `@prisma/client`'s postinstall generates the client: `.prisma`
/// in the `node_modules` holding the package.
const PRISMA_GENERATED_DIR: &str = ".prisma";

/// The project's `node_modules/.prisma`, when the running package is
/// `@prisma/client` hoisted into the project's `node_modules`, as in the
/// v1 hoisted layout: its postinstall generates the client there, beside
/// the package. That is the only place in the project's `node_modules` a
/// script may write. Unsandboxed LPM runs `node_modules/.bin` commands and
/// follows the root package links, other packages' files can be hardlinks
/// into the shared store, and any package other than `@prisma/client`
/// could rewrite the generated client the app loads.
pub(crate) fn hoisted_prisma_client_dir(
    project_dir: &Path,
    package_dir: &Path,
    package_name: &str,
) -> Option<PathBuf> {
    if package_name != "@prisma/client" {
        return None;
    }
    let node_modules = project_dir.join("node_modules");
    let hoisted_client = node_modules.join("@prisma").join("client");
    if package_dir == hoisted_client {
        return Some(node_modules.join(PRISMA_GENERATED_DIR));
    }
    // Project-local virtual store (standalone or shared workspace root):
    // `<root>/node_modules/.lpm/<key>/node_modules/@prisma/client` generates into
    // sibling `<root>/node_modules/.lpm/<key>/node_modules/.prisma`.
    for (depth, ancestor) in project_dir.ancestors().enumerate() {
        if depth > 0
            && !ancestor.join("package.json").is_file()
            && !ancestor.join("pnpm-workspace.yaml").is_file()
        {
            continue;
        }
        let local_links = ancestor.join("node_modules").join(".lpm");
        if let Some((pkg_key_dir, _)) = package_links_root(&local_links, package_dir) {
            let entry_nm = pkg_key_dir.join("node_modules");
            let entry_client = entry_nm.join("@prisma").join("client");
            if package_dir == entry_client
                || std::fs::canonicalize(package_dir)
                    .ok()
                    .zip(std::fs::canonicalize(&entry_client).ok())
                    .is_some_and(|(a, b)| a == b)
            {
                return Some(entry_nm.join(PRISMA_GENERATED_DIR));
            }
        }
    }
    None
}

/// Package-scoped optional macOS tool cache directories under
/// `~/Library/Caches` (Electron, Cypress, Playwright).
///
/// Only the matching package family receives write access, and if `Library`,
/// `Library/Caches`, or the tool directory itself is a symlink (for example a
/// CI runner redirecting `~/Library/Caches` to another volume), the grant is
/// omitted instead of failing unrelated builds.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn macos_tool_cache_dirs(spec: &SandboxSpec) -> Vec<PathBuf> {
    let name = spec.package_name.as_str();
    let rel_leaf = if matches!(
        name,
        "electron" | "electron-chromedriver" | "electron-mksnapshot" | "electron-nightly"
    ) || name.starts_with("@electron/")
    {
        "electron"
    } else if name == "cypress" || name.starts_with("@cypress/") {
        "Cypress"
    } else if matches!(
        name,
        "playwright"
            | "playwright-core"
            | "playwright-chromium"
            | "playwright-firefox"
            | "playwright-webkit"
    ) || name.starts_with("@playwright/")
    {
        "ms-playwright"
    } else {
        return Vec::new();
    };
    let library = spec.home_dir.join("Library");
    let caches = library.join("Caches");
    let leaf = caches.join(rel_leaf);
    for candidate in [&library, &caches, &leaf] {
        if let Ok(meta) = std::fs::symlink_metadata(candidate)
            && (meta.file_type().is_symlink() || !meta.is_dir())
        {
            return Vec::new();
        }
    }
    vec![leaf]
}

/// Narrow per-dependency scratch directories that `node-gyp`'s `make`
/// generator writes under `<links>/<pkg_key>/<dep_key>` when a package with
/// `binding.gyp` depends on a sibling store package containing `*.gyp` files
/// (such as `node-addon-api`). Grants write access only to those narrow
/// scratch directories, never to `<links>/<pkg_key>` itself where
/// `.lpm-link-meta.json` and `node_modules/` symlinks live.
pub fn gyp_target_write_dirs(spec: &SandboxSpec) -> Vec<PathBuf> {
    use std::collections::BTreeSet;
    use std::path::Component;

    if !spec.package_dir.join("binding.gyp").is_file() {
        return Vec::new();
    }
    let Some((links_dir, pkg_key_dir, pkg_key_name)) = spec
        .project_dir
        .ancestors()
        .map(|ancestor| ancestor.join("node_modules").join(".lpm"))
        .filter(|dir| dir.is_dir())
        .chain([
            spec.store_root.join("v2").join("links"),
            spec.store_root.join("v3").join("links"),
        ])
        .find_map(|links_dir| {
            package_links_root(&links_dir, &spec.package_dir)
                .map(|(dir, key)| (links_dir, dir, key))
        })
    else {
        return Vec::new();
    };
    let mut dep_keys = BTreeSet::new();
    for dep_dir in &spec.dependency_read_dirs {
        let Some((_, dep_key_name)) = package_links_root(&links_dir, dep_dir) else {
            continue;
        };
        if dep_key_name == pkg_key_name {
            continue;
        }
        if !matches!(
            Path::new(&dep_key_name).components().next(),
            Some(Component::Normal(_))
        ) || dep_key_name == "node_modules"
            || dep_key_name.starts_with('.')
        {
            continue;
        }
        if dir_contains_gyp_file(dep_dir) {
            dep_keys.insert(dep_key_name);
        }
    }
    let canonical_pkg_key_dir = std::fs::canonicalize(&pkg_key_dir).unwrap_or(pkg_key_dir);
    dep_keys
        .into_iter()
        .map(|dep_key| canonical_pkg_key_dir.join(dep_key))
        .collect()
}

fn package_links_root(links_dir: &Path, package_dir: &Path) -> Option<(PathBuf, String)> {
    use std::path::Component;

    let strip = |base: &Path, target: &Path| -> Option<(PathBuf, String)> {
        let rest = target.strip_prefix(base).ok()?;
        let mut comps = rest.components();
        let Component::Normal(key) = comps.next()? else {
            return None;
        };
        let Component::Normal(nm) = comps.next()? else {
            return None;
        };
        if nm != "node_modules" {
            return None;
        }
        let key_str = key.to_str()?.to_string();
        Some((base.join(key), key_str))
    };

    if let Some(found) = strip(links_dir, package_dir) {
        return Some(found);
    }
    let canon_links = std::fs::canonicalize(links_dir).ok()?;
    let canon_pkg = std::fs::canonicalize(package_dir).ok()?;
    strip(&canon_links, &canon_pkg)
}

fn dir_contains_gyp_file(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        path.extension().and_then(|ext| ext.to_str()) == Some("gyp") && path.is_file()
    })
}

/// Creates the directories one package's sandbox grants that may not
/// exist yet: landlock and the Windows DACLs grant only existing paths,
/// and the script can't create them itself, as their parent stays
/// read-only. A link in their place is refused, not followed.
fn prepare_package_write_dirs(
    spec: &SandboxSpec,
    build_cache_isolation: bool,
) -> Result<(), SandboxError> {
    if !build_cache_isolation {
        if let Some(dir) =
            hoisted_prisma_client_dir(&spec.project_dir, &spec.package_dir, &spec.package_name)
        {
            if let Some(relative) = dir
                .strip_prefix(&spec.project_dir)
                .ok()
                .map(Path::to_path_buf)
                .or_else(|| {
                    let canon_proj = std::fs::canonicalize(&spec.project_dir).ok()?;
                    dir.strip_prefix(&canon_proj).ok().map(Path::to_path_buf)
                })
            {
                config::validate_project_write_dir(spec, &relative)?;
                ensure_writable_dir_exists(&dir)?;
                config::validate_project_write_dir(spec, &relative)?;
            } else {
                // Shared workspace root virtual store lives in an ancestor
                // workspace root outside `spec.project_dir`. Walk and validate
                // every ancestor from the workspace root down to `.prisma` so
                // no symlink or Windows junction sits anywhere on the chain.
                let workspace_root_anchor = dir
                    .ancestors()
                    .find(|ancestor| {
                        ancestor.join("node_modules").join(".lpm")
                            == dir
                                .parent()
                                .and_then(Path::parent)
                                .and_then(Path::parent)
                                .unwrap_or_else(|| Path::new(""))
                    })
                    .or_else(|| dir.parent().and_then(Path::parent));
                if let Some(anchor) = workspace_root_anchor
                    && let Ok(rel_chain) = dir.strip_prefix(anchor)
                {
                    let mut cur = anchor.to_path_buf();
                    for comp in rel_chain.components() {
                        cur.push(comp);
                        match std::fs::symlink_metadata(&cur) {
                            Ok(meta)
                                if meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta) => {}
                            Ok(_) => {
                                return Err(SandboxError::InvalidSpec {
                                    reason: format!(
                                        "refusing prisma write path component that is not a real directory: {}",
                                        cur.display()
                                    ),
                                });
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound && cur == dir => {}
                            Err(e) => {
                                return Err(SandboxError::InvalidSpec {
                                    reason: format!(
                                        "failed to inspect prisma write ancestor {}: {e}",
                                        cur.display()
                                    ),
                                });
                            }
                        }
                    }
                }
                ensure_writable_dir_exists(&dir)?;
                let meta =
                    std::fs::symlink_metadata(&dir).map_err(|e| SandboxError::InvalidSpec {
                        reason: format!(
                            "failed to verify prisma write directory {}: {e}",
                            dir.display()
                        ),
                    })?;
                if lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir() {
                    return Err(SandboxError::InvalidSpec {
                        reason: format!(
                            "refusing prisma write directory that is not a real directory: {}",
                            dir.display()
                        ),
                    });
                }
            }
        }
        #[cfg(target_os = "macos")]
        if !macos_tool_cache_dirs(spec).is_empty() {
            let caches_parent = spec.home_dir.join("Library").join("Caches");
            ensure_writable_dir_exists(&caches_parent)?;
        }
    }
    for dir in gyp_target_write_dirs(spec) {
        if let Ok(meta) = std::fs::symlink_metadata(&dir)
            && (lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir())
        {
            return Err(SandboxError::InvalidSpec {
                reason: format!(
                    "refusing gyp scratch directory that is not a real directory: {}",
                    dir.display()
                ),
            });
        }
        ensure_writable_dir_exists(&dir)?;
        let meta = std::fs::symlink_metadata(&dir).map_err(|e| SandboxError::InvalidSpec {
            reason: format!(
                "failed to verify gyp scratch directory {}: {e}",
                dir.display()
            ),
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(SandboxError::InvalidSpec {
                reason: format!(
                    "refusing gyp scratch directory that is not a real directory: {}",
                    dir.display()
                ),
            });
        }
    }
    Ok(())
}

/// Ensure the "standard" writable subpaths referenced by the sandbox
/// profile actually exist on disk, creating any that don't: the per-user
/// tool caches (`~/.cache`, `~/.node-gyp`, `~/.npm`), whose parent, the
/// home directory, scripts can't write.
///
/// Also pre-creates every entry of `spec.extra_write_dirs`. Every
/// backend grants only paths that exist, so a user-declared
/// `sandboxWriteDirs: ["build-output"]` entry that doesn't would be
/// accepted by the validator and then denied at runtime: the script's
/// own `mkdir build-output` in the read-only project directory fails.
/// Pre-creating means every entry exists when the backend renders its
/// grants, so the script can write there.
///
/// Callers (build.rs production path + compat-corpus test fixtures)
/// invoke this once before spawning scripts. Paths that already
/// exist are left alone.
///
/// Errors surface as `SandboxError::InvalidSpec` with an actionable
/// reason so the caller can distinguish "sandbox couldn't prep the
/// filesystem" from "the sandbox itself failed."
pub fn prepare_writable_dirs(spec: &SandboxSpec) -> Result<(), SandboxError> {
    config::validate_builtin_write_dirs(spec)?;
    // Built-in writable subpaths first. These mirror the
    // standard-allow-set entries every backend renders into its
    // profile / ruleset / DACL grants.
    let builtin = [
        spec.home_dir.join(".cache"),
        spec.home_dir.join(".node-gyp"),
        spec.home_dir.join(".npm"),
    ];
    for p in &builtin {
        ensure_writable_dir_exists(p)?;
    }
    config::validate_builtin_write_dirs(spec)?;

    // Then user-declared `sandboxWriteDirs`. These are the effective
    // paths returned by `load_sandbox_write_dirs`. Revalidation before
    // and after creation rejects a link or reparse point introduced
    // between manifest validation and backend construction. Creating
    // them here closes the
    // "declared-but-not-yet-on-disk" gap that would otherwise
    // surface as a runtime denial on Windows.
    for (index, p) in spec.extra_write_dirs.iter().enumerate() {
        config::revalidate_effective_write_dir(p, index)?;
        ensure_writable_dir_exists(p)?;
        config::revalidate_effective_write_dir(p, index)?;
    }
    Ok(())
}

fn ensure_writable_dir_exists(p: &std::path::Path) -> Result<(), SandboxError> {
    if !p.exists()
        && let Err(e) = std::fs::create_dir_all(p)
    {
        return Err(SandboxError::InvalidSpec {
            reason: format!(
                "failed to prepare writable dir {}: {e}. The sandbox needs \
                     this path to exist before scripts run — see \
                     `prepare_writable_dirs` docs.",
                p.display()
            ),
        });
    }
    Ok(())
}

/// Tear down the entire process tree for a sandboxed child by PID.
///
/// On Linux this is a no-op: the install pipeline kills the child's
/// process group directly via `kill(-pid, SIGKILL)`, and the seccomp
/// filter keeps every descendant from leaving that group.
///
/// On macOS a descendant can leave the group with `setsid`, so this ends
/// every process still running under the Seatbelt profile of the
/// [`Sandbox::spawn`] that started `pid`, wherever it sits in the
/// process tree.
///
/// On Windows a [`spawn_tracked_command`] child is attached to a Job
/// Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` whose handle the
/// sandbox crate keeps, so `child.kill()` alone ends only the root
/// process. This calls `TerminateJobObject`, which ends every member of
/// the tree, then closes the handle. A sandboxed lifecycle child is the
/// AppContainer helper, whose script runs in a Job Object the sandbox
/// crate made and holds beside the helper. This ends the helper, then
/// every process in that Job, and waits until the Job counts none. An
/// ended helper can't take back what it set for the run, so another
/// helper process then takes that back.
///
/// Idempotent: PIDs without a tracked entry (Linux; Windows children
/// that exited normally) are silent no-ops. Always pair with
/// `Child::kill()`.
///
/// # Errors
///
/// [`SurvivingProcesses`] on macOS when processes the spawn started were
/// still running after every sweep.
pub fn terminate_sandbox_tree(_pid: u32) -> Result<(), SurvivingProcesses> {
    #[cfg(target_os = "windows")]
    {
        windows::terminate_sandbox_tree(_pid);
        windows_appcontainer::end_run(_pid);
    }
    #[cfg(target_os = "macos")]
    return seatbelt_tree::terminate_sandbox_tree(_pid);
    #[cfg(not(target_os = "macos"))]
    Ok(())
}

/// Release the tracker entry for a child that exited normally (no
/// timeout, no panic), ending any descendant it left running. On Linux
/// this is a no-op. On macOS it ends every process still running under
/// the child's Seatbelt profile, as [`terminate_sandbox_tree`] does. On
/// Windows it closes the cached Job Object handle of a
/// [`spawn_tracked_command`] child, or the helper's process handle and
/// the Job kept for a sandboxed lifecycle child; without it the tracker
/// keeps them open for the parent's lifetime. Where a sandboxed
/// child's helper was stopped from outside, this also ends the script it
/// left and has what the run set taken back, which can take some seconds.
/// The
/// timeout-kill path uses [`terminate_sandbox_tree`] instead, which also
/// releases the entry.
///
/// Idempotent: missing entries are silent no-ops.
///
/// # Errors
///
/// [`SurvivingProcesses`] as for [`terminate_sandbox_tree`]. The script
/// should then count as failed: its processes outlived it.
pub fn release_sandbox_tracker(_pid: u32) -> Result<(), SurvivingProcesses> {
    #[cfg(target_os = "windows")]
    {
        windows::release_sandbox_tracker_entry(_pid);
        windows_appcontainer::finish_run(_pid);
    }
    #[cfg(target_os = "macos")]
    return seatbelt_tree::terminate_sandbox_tree(_pid);
    #[cfg(not(target_os = "macos"))]
    Ok(())
}

/// Whether the sandboxed child `_pid` is still to start the script it was
/// spawned for. Only a Windows child can be: its helper first waits for
/// another run of the package's scripts in the project to end, and then
/// sets the sandbox up. Elsewhere the child starts as its script.
pub fn sandboxed_script_is_yet_to_start(_pid: u32) -> bool {
    #[cfg(target_os = "windows")]
    return windows_appcontainer::script_is_yet_to_start(_pid);
    #[cfg(not(target_os = "windows"))]
    false
}

/// Processes a sandboxed spawn started that were still running when
/// cleanup gave up on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "{count} process{plural} it started could not be ended",
    plural = if *count == 1 { "" } else { "es" }
)]
pub struct SurvivingProcesses {
    /// How many were found by the last sweep.
    pub count: usize,
}

/// Spawn a command in an OS process-tree container without applying
/// filesystem or network restrictions.
///
/// Unix starts the child in a new process group. Windows starts it
/// suspended, attaches a kill-on-close Job Object, and resumes it only
/// after attachment succeeds. Callers must pair normal completion with
/// [`release_sandbox_tracker`] and timeout cleanup with
/// [`terminate_sandbox_tree`].
pub fn spawn_tracked_command(
    command: &mut std::process::Command,
) -> Result<std::process::Child, SandboxError> {
    #[cfg(target_os = "windows")]
    {
        windows::spawn_tracked_command(command)
    }

    #[cfg(not(target_os = "windows"))]
    {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        spawn_once_its_program_is_closed(command).map_err(|error| SandboxError::SpawnFailed {
            reason: error.to_string(),
        })
    }
}

/// The sandbox helper a GitHub release ships for this build's architecture.
const RELEASE_HELPER_ASSET: &str = if cfg!(target_arch = "aarch64") {
    "lpm-sandbox-helper-win32-arm64.exe"
} else {
    "lpm-sandbox-helper-win32-x64.exe"
};

fn helper_missing_message(searched: &[PathBuf]) -> String {
    let location = if searched.is_empty() {
        "beside the running lpm".to_string()
    } else {
        let places: Vec<String> = searched
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        format!("at {}", places.join(" or "))
    };
    format!(
        "lpm-sandbox-helper.exe, which runs lifecycle scripts in an AppContainer, isn't \
         {location}. Reinstall `@lpm-registry/cli` with the package manager that installed lpm \
         to restore it. For a cargo install, install it beside lpm with `cargo install --git \
         https://github.com/lpm-dev/rust-client --tag v{version} lpm-sandbox --bin \
         lpm-sandbox-helper`. For a binary from a GitHub release, save that release's \
         {RELEASE_HELPER_ASSET} beside it as lpm-sandbox-helper.exe. If it lives \
         elsewhere, set LPM_SANDBOX_HELPER to its path, or re-run with --no-sandbox to run \
         scripts without containment",
        version = env!("CARGO_PKG_VERSION"),
    )
}

/// Removes the sandbox access `package`'s lifecycle scripts were given in
/// `project_dir`, once the package leaves the project: on Windows, what
/// its AppContainer identity there was granted, and its profile. `false`
/// when it had none, as on other systems. After a failure,
/// [`release_identities_left_behind`] tries again.
pub fn release_package_identity(
    project_dir: &Path,
    package: &str,
) -> Result<bool, IdentityLeftBehind> {
    #[cfg(target_os = "windows")]
    {
        windows_appcontainer::release_package_identity(project_dir, package)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (project_dir, package);
        Ok(false)
    }
}

/// A package left its project, and the sandbox access its scripts had
/// there couldn't be removed. Says what to do about it.
#[derive(Debug, thiserror::Error)]
#[error("{error}. {}", match .unrecorded {
    None => "Run `lpm cache clean` to try again".to_owned(),
    Some(why) => format!(
        "`lpm cache clean` removes that access once the project is gone; that it tries \
         before then couldn't be recorded: {why}"
    ),
})]
pub struct IdentityLeftBehind {
    /// Why the access is still there.
    pub error: SandboxError,
    /// Why [`release_identities_left_behind`] won't try again while the
    /// project exists; `None` when it will.
    pub unrecorded: Option<String>,
}

/// The identities [`release_identities_left_behind`] took access from,
/// and what it couldn't release. One that had no access left is released
/// without being counted.
#[derive(Debug, Default)]
pub struct ReleasedIdentities {
    /// Identities of projects that no longer exist.
    pub of_removed_projects: usize,
    /// Identities that couldn't be released when their package left a
    /// project that is still there.
    pub of_removed_packages: usize,
    /// Why each of the others couldn't be released.
    pub failed: Vec<SandboxError>,
}

/// [`release_package_identity`] for every identity that was left behind:
/// one whose project no longer exists, and one that couldn't be released
/// when its package left the project. One that keeps failing, as one
/// whose grant only an administrator can remove does, doesn't hold back
/// the rest.
pub fn release_identities_left_behind() -> ReleasedIdentities {
    #[cfg(target_os = "windows")]
    {
        windows_appcontainer::release_identities_left_behind()
    }
    #[cfg(not(target_os = "windows"))]
    {
        ReleasedIdentities::default()
    }
}

/// Spawns `command`, waiting out ETXTBSY: a program this process just wrote
/// can't be executed while a child another thread forked before its write
/// was closed still holds it open, which lasts until that child execs.
#[cfg(not(target_os = "windows"))]
fn spawn_once_its_program_is_closed(
    command: &mut std::process::Command,
) -> std::io::Result<std::process::Child> {
    let mut pause = std::time::Duration::from_millis(5);
    for _ in 0..6 {
        match command.spawn() {
            Err(error) if is_busy_text(&error) => {
                std::thread::sleep(pause);
                pause *= 2;
            }
            spawned => return spawned,
        }
    }
    command.spawn()
}

#[cfg(unix)]
fn is_busy_text(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(libc::ETXTBSY)
}

#[cfg(not(any(unix, target_os = "windows")))]
fn is_busy_text(_error: &std::io::Error) -> bool {
    false
}

/// User-facing remediation string for [`SandboxError::UnsupportedPlatform`].
///
/// Centralized so unsupported platforms share consistent wording and
/// the CLI-side message test has a single source of truth.
///
/// The remediation names `--no-sandbox` as a single flag.
///
/// Only platforms without a backend (FreeBSD, OpenBSD, illumos, etc.)
/// reach it; a Windows install without its helper gets
/// [`SandboxError::HelperMissing`] instead.
pub fn unsupported_remediation(platform: &str) -> String {
    format!(
        "{platform} has no LPM sandbox backend. Re-run with \
		 --no-sandbox to execute scripts without containment, or set \
		 script-policy = deny."
    )
}

fn validate_spec(spec: &SandboxSpec) -> Result<(), SandboxError> {
    if spec.package_name.is_empty() {
        return Err(SandboxError::InvalidSpec {
            reason: "package_name is empty".into(),
        });
    }
    if spec.package_version.is_empty() {
        return Err(SandboxError::InvalidSpec {
            reason: "package_version is empty".into(),
        });
    }
    for (field, path) in [
        ("package_dir", &spec.package_dir),
        ("project_dir", &spec.project_dir),
        ("store_root", &spec.store_root),
        ("home_dir", &spec.home_dir),
        ("tmpdir", &spec.tmpdir),
    ] {
        if !path.is_absolute() {
            // `tmpdir` is the one field that's commonly sourced from
            // a user-controlled env var (`TMPDIR` on Unix, `TMP`/
            // `TEMP` on Windows) rather than a path we constructed
            // internally. A relative value usually means the env var
            // itself is misconfigured — surface that hint in the
            // error so the user can fix the root cause rather than
            // chasing the call site. The rationale for rejecting (vs
            // silently canonicalizing) a relative tmpdir: any relative
            // path is interpreted against the process cwd, which can
            // differ from user intent and is not verifiable at sandbox
            // construction time.
            let reason = if field == "tmpdir" {
                format!(
                    "tmpdir must be absolute, got {}. Common cause: \
                     the TMPDIR (Unix) or TMP / TEMP (Windows) env var \
                     is set to a relative path. Unset it, or set it to \
                     an absolute path, before invoking lpm.",
                    path.display()
                )
            } else {
                format!("{field} must be absolute, got {}", path.display())
            };
            return Err(SandboxError::InvalidSpec { reason });
        }
    }
    let canonical_home = std::fs::canonicalize(&spec.home_dir).ok();
    for folder in &spec.workspace_read_dirs {
        let canonical_folder = std::fs::canonicalize(&folder.dir).ok();
        let homes = std::iter::once(&spec.home_dir).chain(canonical_home.as_ref());
        let holds_home = homes.into_iter().any(|home| {
            std::iter::once(&folder.dir)
                .chain(canonical_folder.as_ref())
                .any(|dir| home.starts_with(dir))
        });
        if holds_home {
            return Err(SandboxError::InvalidSpec {
                reason: format!(
                    "workspace folder {} holds the home directory; a lifecycle script can't be given it",
                    folder.dir.display()
                ),
            });
        }
    }
    let absolute_without_traversal = |path: &Path| {
        path.is_absolute()
            && !path
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
    };
    let workspace_paths = spec
        .workspace_read_dirs
        .iter()
        .flat_map(|folder| std::iter::once(&folder.dir).chain(&folder.excluded));
    if !spec
        .dependency_read_dirs
        .iter()
        .chain(&spec.dependency_links)
        .chain(workspace_paths)
        .all(|path| absolute_without_traversal(path))
    {
        return Err(SandboxError::InvalidSpec {
            reason:
                "dependency read directories and links must be absolute without parent traversal"
                    .into(),
        });
    }
    if !spec
        .source_read_dirs
        .iter()
        .all(|path| absolute_without_traversal(path))
    {
        return Err(SandboxError::InvalidSpec {
            reason: "source read directories must be absolute without parent traversal".into(),
        });
    }
    for root in &spec.dependency_package_roots {
        // A root may be granted whole, so it must hold none of these.
        let holds = |path: &Path| path.starts_with(root);
        if !absolute_without_traversal(root)
            || root.parent().is_none()
            || holds(&spec.home_dir)
            || holds(&spec.project_dir)
            || holds(&spec.store_root)
        {
            return Err(SandboxError::InvalidSpec {
                reason: format!(
                    "dependency package root {} must be an absolute store package folder \
                     that holds no home, project or store root",
                    root.display()
                ),
            });
        }
    }
    config::validate_builtin_write_dirs(spec)?;
    for path in &spec.secret_read_allow {
        config::validate_read_file(&spec.project_dir, path)?;
    }
    for (i, p) in spec.extra_write_dirs.iter().enumerate() {
        if !p.is_absolute() {
            return Err(SandboxError::InvalidSpec {
                reason: format!(
                    "extra_write_dirs[{i}] must be absolute after resolution, got {}",
                    p.display()
                ),
            });
        }
        config::revalidate_effective_write_dir(p, i)?;
    }
    Ok(())
}

/// No-op sandbox backend. Used only for [`SandboxMode::Disabled`] —
/// spawns the command with no containment applied. Not available to
/// [`SandboxMode::Enforce`] or [`SandboxMode::LogOnly`].
pub struct NoopSandbox {
    #[allow(dead_code)]
    spec: SandboxSpec,
    mode: SandboxMode,
}

impl Sandbox for NoopSandbox {
    fn spawn(&self, cmd: SandboxedCommand) -> Result<std::process::Child, SandboxError> {
        let mut command = std::process::Command::new(&cmd.program);
        #[cfg(windows)]
        crate::windows_command_line::apply_arguments(&mut command, &cmd.program, &cmd.args);
        #[cfg(not(windows))]
        command.args(&cmd.args);
        if cmd.env_clear {
            command.env_clear();
        }
        for (k, v) in &cmd.envs {
            command.env(k, v);
        }
        cmd.configure_current_dir(&mut command);
        command.stdout(std::process::Stdio::from(cmd.stdout));
        command.stderr(std::process::Stdio::from(cmd.stderr));
        command.stdin(std::process::Stdio::from(cmd.stdin));
        // Put the child in its own process group so the caller's
        // timeout path can kill the whole tree with `kill(-pid, SIGKILL)`.
        // Matches the other backends (Seatbelt, Landlock) — keeps
        // `--no-sandbox` behaving like the legacy direct-spawn in
        // every observable way.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        command.spawn().map_err(|e| SandboxError::SpawnFailed {
            reason: e.to_string(),
        })
    }

    fn backend_name(&self) -> &'static str {
        "noop"
    }

    fn mode(&self) -> SandboxMode {
        self.mode
    }

    fn posture(&self) -> SandboxPosture {
        SandboxPosture::Disabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Platform-aware fixture. `validate_spec` requires every path
    /// to be absolute by the calling OS's definition — `/home/u/...`
    /// is absolute on Unix but **NOT** on Windows (Windows requires a
    /// drive letter prefix or UNC root). The cfg block below keeps
    /// the existing Unix paths verbatim and provides a drive-letter
    /// equivalent for Windows so the same assertions pass on both.
    fn sample_spec() -> SandboxSpec {
        #[cfg(not(target_os = "windows"))]
        const PKG_DIR: &str = "/home/u/.lpm/store/prisma@5.22.0";
        #[cfg(not(target_os = "windows"))]
        const PROJECT_DIR: &str = "/home/u/proj";
        #[cfg(not(target_os = "windows"))]
        const STORE_ROOT: &str = "/home/u/.lpm/store";
        #[cfg(not(target_os = "windows"))]
        const HOME_DIR: &str = "/home/u";
        #[cfg(not(target_os = "windows"))]
        const TMPDIR: &str = "/tmp";

        #[cfg(target_os = "windows")]
        const PKG_DIR: &str = r"C:\lpm-test\home\u\.lpm\store\prisma@5.22.0";
        #[cfg(target_os = "windows")]
        const PROJECT_DIR: &str = r"C:\lpm-test\home\u\proj";
        #[cfg(target_os = "windows")]
        const STORE_ROOT: &str = r"C:\lpm-test\home\u\.lpm\store";
        #[cfg(target_os = "windows")]
        const HOME_DIR: &str = r"C:\lpm-test\home\u";
        #[cfg(target_os = "windows")]
        const TMPDIR: &str = r"C:\lpm-test\tmp";

        SandboxSpec {
            package_dir: PathBuf::from(PKG_DIR),
            project_dir: PathBuf::from(PROJECT_DIR),
            package_name: "prisma".into(),
            package_version: "5.22.0".into(),
            store_root: PathBuf::from(STORE_ROOT),
            home_dir: PathBuf::from(HOME_DIR),
            tmpdir: PathBuf::from(TMPDIR),
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: Vec::new(),
        }
    }

    #[test]
    fn an_identity_left_behind_says_when_its_release_is_tried_again() {
        let left_behind = |unrecorded: Option<&str>| IdentityLeftBehind {
            error: SandboxError::IdentityCleanupFailed {
                project: PathBuf::from("/project"),
                package: "esbuild".to_owned(),
                reason: "the identity is held".to_owned(),
            },
            unrecorded: unrecorded.map(str::to_owned),
        };

        assert_eq!(
            left_behind(None).to_string(),
            "couldn't remove the sandbox access esbuild's scripts had in /project: the identity \
             is held. Run `lpm cache clean` to try again"
        );
        assert_eq!(
            left_behind(Some("the record can't be read")).to_string(),
            "couldn't remove the sandbox access esbuild's scripts had in /project: the identity \
             is held. `lpm cache clean` removes that access once the project is gone; that it \
             tries before then couldn't be recorded: the record can't be read"
        );
    }

    /// A program this process, or a child another thread forked, still
    /// holds open for writing can't be executed yet (ETXTBSY); the spawn
    /// waits for the writer to close it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_child_starts_once_the_writer_of_its_program_closes_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let program = directory.path().join("probe");
        std::fs::write(&program, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&program)
            .unwrap();
        let closer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            drop(writer);
        });

        let mut child = spawn_tracked_command(&mut std::process::Command::new(&program)).unwrap();

        assert!(child.wait().unwrap().success());
        closer.join().unwrap();
    }

    #[test]
    fn sandbox_spec_constructs_and_clones() {
        let a = sample_spec();
        let b = a.clone();
        assert_eq!(a.package_name, b.package_name);
        assert_eq!(a.package_dir, b.package_dir);
    }

    #[test]
    fn sandbox_mode_is_copy_and_comparable() {
        let m = SandboxMode::Enforce;
        let n = m;
        assert_eq!(m, n);
        assert_ne!(SandboxMode::Enforce, SandboxMode::LogOnly);
        assert_ne!(SandboxMode::LogOnly, SandboxMode::Disabled);
    }

    #[test]
    fn sandboxed_command_builder_sets_program_and_args() {
        let cmd = SandboxedCommand::new("sh")
            .arg("-c")
            .arg("echo hi")
            .current_dir("/tmp")
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        assert_eq!(cmd.program, OsString::from("sh"));
        assert_eq!(
            cmd.args,
            vec![OsString::from("-c"), OsString::from("echo hi")]
        );
        assert_eq!(cmd.current_dir, Some(PathBuf::from("/tmp")));
        assert!(cmd.env_clear);
        assert_eq!(cmd.envs.len(), 1);
    }

    #[test]
    fn error_display_unsupported_platform_mentions_platform_and_remediation() {
        let e = SandboxError::UnsupportedPlatform {
            platform: "freebsd".into(),
            remediation: unsupported_remediation("freebsd"),
        };
        let msg = format!("{e}");
        assert!(msg.contains("freebsd"), "got: {msg}");
        assert!(msg.contains("has no LPM sandbox backend"), "got: {msg}");
        assert!(msg.contains("--no-sandbox"), "got: {msg}");
        assert!(
            !msg.contains("--unsafe-full-env"),
            "legacy partner flag must be gone: {msg}",
        );
    }

    #[test]
    fn a_missing_helper_names_where_lpm_looked_and_how_to_restore_it() {
        let message = SandboxError::HelperMissing {
            searched: vec![
                PathBuf::from(r"D:\tools\lpm-sandbox-helper.exe"),
                PathBuf::from(r"C:\Users\u\.cargo\bin\lpm-sandbox-helper.exe"),
            ],
        }
        .to_string();
        assert!(
            message.contains(
                r"isn't at D:\tools\lpm-sandbox-helper.exe or C:\Users\u\.cargo\bin\lpm-sandbox-helper.exe."
            ),
            "{message}"
        );
        assert!(
            message.contains("Reinstall `@lpm-registry/cli`"),
            "{message}"
        );
        assert!(
            message.contains(&format!(
                "cargo install --git https://github.com/lpm-dev/rust-client --tag v{} lpm-sandbox --bin lpm-sandbox-helper",
                env!("CARGO_PKG_VERSION")
            )),
            "{message}"
        );
        let asset = if cfg!(target_arch = "aarch64") {
            "lpm-sandbox-helper-win32-arm64.exe"
        } else {
            "lpm-sandbox-helper-win32-x64.exe"
        };
        assert!(
            message.contains(&format!(
                "save that release's {asset} beside it as lpm-sandbox-helper.exe"
            )),
            "{message}"
        );
        assert!(message.contains("LPM_SANDBOX_HELPER"), "{message}");
        assert!(message.contains("--no-sandbox"), "{message}");

        let unknown = SandboxError::HelperMissing {
            searched: Vec::new(),
        }
        .to_string();
        assert!(
            unknown.contains("isn't beside the running lpm."),
            "{unknown}"
        );
    }

    #[test]
    fn error_display_kernel_too_old_carries_versions() {
        let e = SandboxError::KernelTooOld {
            detected: "5.10.0".into(),
            required: "5.13".into(),
            remediation: "upgrade kernel or use --no-sandbox".into(),
        };
        let msg = format!("{e}");
        assert!(msg.contains("5.10.0"));
        assert!(msg.contains("5.13"));
        assert!(msg.contains("landlock"));
    }

    #[test]
    fn error_display_profile_render_failed_contains_reason() {
        let e = SandboxError::ProfileRenderFailed {
            reason: "invalid path in sandboxWriteDirs".into(),
        };
        assert!(format!("{e}").contains("invalid path in sandboxWriteDirs"));
    }

    #[test]
    fn error_display_spawn_failed_contains_reason() {
        let e = SandboxError::SpawnFailed {
            reason: "No such file or directory (os error 2)".into(),
        };
        assert!(format!("{e}").contains("No such file or directory"));
    }

    #[test]
    fn error_display_invalid_spec_contains_reason() {
        let e = SandboxError::InvalidSpec {
            reason: "package_name is empty".into(),
        };
        assert!(format!("{e}").contains("package_name is empty"));
    }

    #[test]
    fn error_display_mode_not_supported_on_platform_names_mode_platform_and_remediation() {
        let e = SandboxError::ModeNotSupportedOnPlatform {
            platform: "linux".into(),
            mode: SandboxMode::LogOnly,
            remediation: "landlock has no observe-only primitive. Use --no-sandbox to \
                debug a sandbox false-positive."
                .into(),
        };
        let msg = format!("{e}");
        assert!(msg.contains("linux"), "got: {msg}");
        assert!(msg.contains("LogOnly"), "got: {msg}");
        // single `--no-sandbox` flag.
        assert!(
            msg.contains("--no-sandbox"),
            "must point at the workaround: {msg}"
        );
    }

    #[test]
    fn unsupported_remediation_generic_unix_names_platform() {
        // Windows is no longer routed
        // through this helper — its own backend generates a richer
        // remediation when strict mode is requested without the
        // degraded opt-in. The helper now produces a uniform
        // message for every platform that genuinely has no backend
        // (FreeBSD, OpenBSD, illumos, …).
        let s = unsupported_remediation("freebsd");
        assert!(s.contains("freebsd"));
        // single `--no-sandbox` flag.
        assert!(s.contains("--no-sandbox"));
        assert!(
            !s.contains("--unsafe-full-env"),
            "legacy partner flag must be gone: {s}",
        );
        assert!(s.contains("script-policy = deny"));
    }

    /// follow-up: every entry of `spec.extra_write_dirs`
    /// must exist on disk after `prepare_writable_dirs` returns.
    /// Without this, a user-declared `sandboxWriteDirs: ["build-output"]`
    /// would survive validation but be denied at runtime: backends
    /// grant only paths that exist, and the script's own `mkdir` in the
    /// read-only project directory fails.
    #[test]
    fn prepare_writable_dirs_rejects_regular_file_builtin_root() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("node_modules"), "private input").unwrap();
        let spec = SandboxSpec {
            project_dir: root.path().to_path_buf(),
            package_dir: root.path().join("package"),
            package_name: "probe".into(),
            package_version: "1.0.0".into(),
            store_root: root.path().join("store"),
            home_dir: root.path().join("home"),
            tmpdir: root.path().join("scratch"),
            read_project_full: false,
            secret_read_allow: vec![],
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: vec![],
        };
        assert!(prepare_writable_dirs(&spec).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn prepare_writable_dirs_rejects_symlinked_builtin_root() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("node_modules")).unwrap();
        let spec = SandboxSpec {
            project_dir: root.path().to_path_buf(),
            package_dir: root.path().join("package"),
            package_name: "probe".into(),
            package_version: "1.0.0".into(),
            store_root: root.path().join("store"),
            home_dir: root.path().join("home"),
            tmpdir: root.path().join("scratch"),
            read_project_full: false,
            secret_read_allow: vec![],
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: vec![],
        };
        assert!(prepare_writable_dirs(&spec).is_err());
    }

    fn spec_with_lpm_home(home: &Path, lpm_home: &Path) -> SandboxSpec {
        let project = home.join("project");
        let package_dir = lpm_home.join("store").join("probe@1.0.0");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&package_dir).unwrap();
        SandboxSpec {
            package_dir,
            project_dir: project,
            package_name: "probe".into(),
            package_version: "1.0.0".into(),
            store_root: lpm_home.join("store"),
            home_dir: home.to_path_buf(),
            tmpdir: home.join("scratch"),
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: Vec::new(),
        }
    }

    #[test]
    fn a_script_is_not_sandboxed_with_lpm_home_inside_a_directory_scripts_may_reach() {
        for grant in [".cache", ".node-gyp", ".npm", ".nvm/versions"] {
            let tmp = tempfile::tempdir().unwrap();
            let home = std::fs::canonicalize(tmp.path()).unwrap();
            let lpm_home = home.join(grant).join("lpm");
            let error = config::validate_lpm_home_outside_script_grants(
                &spec_with_lpm_home(&home, &lpm_home),
                false,
            )
            .expect_err("scripts could read or rewrite LPM's store, CA key and credentials");
            assert!(
                matches!(&error, SandboxError::LpmHomeReachable { grant: reached, .. } if *reached == grant),
                "{grant}: {error}"
            );
        }
    }

    #[test]
    fn a_build_cache_isolated_script_refuses_only_the_lpm_homes_it_can_still_reach() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        for grant in [".cache", ".npm"] {
            config::validate_lpm_home_outside_script_grants(
                &spec_with_lpm_home(&home, &home.join(grant).join("lpm")),
                true,
            )
            .unwrap_or_else(|error| panic!("{grant} isn't granted under isolation: {error}"));
        }
        for grant in [".node-gyp", ".nvm/versions"] {
            config::validate_lpm_home_outside_script_grants(
                &spec_with_lpm_home(&home, &home.join(grant).join("lpm")),
                true,
            )
            .expect_err(grant);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_script_is_not_sandboxed_with_lpm_home_linked_into_a_directory_scripts_may_reach() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let real = home.join(".cache").join("lpm");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, home.join(".lpm")).unwrap();
        let error = config::validate_lpm_home_outside_script_grants(
            &spec_with_lpm_home(&home, &home.join(".lpm")),
            false,
        )
        .expect_err("the link leads LPM_HOME into ~/.cache");
        assert!(
            matches!(error, SandboxError::LpmHomeReachable { .. }),
            "{error}"
        );
    }

    #[test]
    fn a_script_is_sandboxed_with_lpm_home_in_its_default_place() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        config::validate_lpm_home_outside_script_grants(
            &spec_with_lpm_home(&home, &home.join(".lpm")),
            false,
        )
        .unwrap();
    }

    #[test]
    fn macos_tool_cache_allowlist_covers_playwright_and_electron_companion_packages() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        for (pkg, expected_leaf) in [
            ("electron", "electron"),
            ("electron-chromedriver", "electron"),
            ("electron-mksnapshot", "electron"),
            ("electron-nightly", "electron"),
            ("playwright", "ms-playwright"),
            ("playwright-core", "ms-playwright"),
            ("playwright-chromium", "ms-playwright"),
            ("playwright-firefox", "ms-playwright"),
            ("playwright-webkit", "ms-playwright"),
            ("cypress", "Cypress"),
        ] {
            let mut spec = spec_with_lpm_home(&home, &home.join(".lpm"));
            spec.package_name = pkg.into();
            assert_eq!(
                macos_tool_cache_dirs(&spec),
                vec![home.join("Library").join("Caches").join(expected_leaf)],
                "{pkg}"
            );
        }
        let mut unrelated = spec_with_lpm_home(&home, &home.join(".lpm"));
        unrelated.package_name = "playwright-extra-thirdparty".into();
        assert!(macos_tool_cache_dirs(&unrelated).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_tool_cache_boundaries_reject_lpm_home_and_project_state_inside_tool_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        for (pkg, leaf, expected_grant) in [
            (
                "playwright-chromium",
                "ms-playwright",
                "Library/Caches/ms-playwright",
            ),
            ("electron-nightly", "electron", "Library/Caches/electron"),
            ("cypress", "Cypress", "Library/Caches/Cypress"),
        ] {
            let cache_root = home.join("Library").join("Caches").join(leaf);
            std::fs::create_dir_all(&cache_root).unwrap();

            let mut lpm_in_cache = spec_with_lpm_home(&home, &cache_root.join("lpm"));
            lpm_in_cache.package_name = pkg.into();
            let err = config::validate_lpm_home_outside_script_grants(&lpm_in_cache, false)
                .expect_err("LPM_HOME inside a granted macOS tool cache must be rejected");
            assert!(
                matches!(&err, SandboxError::LpmHomeReachable { grant, .. } if *grant == expected_grant),
                "{pkg}: {err}"
            );
            config::validate_lpm_home_outside_script_grants(&lpm_in_cache, true)
                .expect("build-cache isolation does not grant macOS tool caches");

            let project_in_cache = cache_root.join("project");
            std::fs::create_dir_all(&project_in_cache).unwrap();
            let mut project_spec = spec_with_lpm_home(&home, &home.join(".lpm"));
            project_spec.package_name = pkg.into();
            project_spec.project_dir = project_in_cache;
            let proj_err = config::validate_project_state_boundary(&project_spec, false)
                .expect_err("project/.lpm inside a granted macOS tool cache must be rejected");
            assert!(
                matches!(proj_err, SandboxError::InvalidSpec { .. }),
                "{pkg}: {proj_err}"
            );
            config::validate_project_state_boundary(&project_spec, true)
                .expect("build-cache isolation skips macOS tool cache project boundary");
        }
    }

    fn hoisted_spec(project: &Path, name: &str) -> SandboxSpec {
        let mut package_dir = project.join("node_modules");
        package_dir.extend(name.split('/'));
        std::fs::create_dir_all(&package_dir).unwrap();
        SandboxSpec {
            package_dir,
            project_dir: project.to_path_buf(),
            package_name: name.into(),
            package_version: "5.22.0".into(),
            store_root: project.join("store"),
            home_dir: project.join("home"),
            tmpdir: project.join("tmpdir"),
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: Vec::new(),
        }
    }

    #[test]
    fn a_hoisted_prisma_client_gets_its_generated_client_dir_prepared() {
        let tmp = tempfile::tempdir().unwrap();
        let project = std::fs::canonicalize(tmp.path()).unwrap();

        prepare_package_write_dirs(&hoisted_spec(&project, "@prisma/client"), false).unwrap();

        assert!(project.join("node_modules").join(".prisma").is_dir());
    }

    #[test]
    fn other_hoisted_packages_get_nothing_prepared_beside_them() {
        let tmp = tempfile::tempdir().unwrap();
        let project = std::fs::canonicalize(tmp.path()).unwrap();

        prepare_package_write_dirs(&hoisted_spec(&project, "esbuild"), false).unwrap();

        let entries: Vec<_> = std::fs::read_dir(project.join("node_modules"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, ["esbuild"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_generated_client_dir_is_refused_rather_than_granted() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let project = std::fs::canonicalize(tmp.path()).unwrap();
        let spec = hoisted_spec(&project, "@prisma/client");
        std::os::unix::fs::symlink(outside.path(), project.join("node_modules").join(".prisma"))
            .unwrap();

        assert!(prepare_package_write_dirs(&spec, false).is_err());
    }

    #[test]
    fn prepare_writable_dirs_creates_extra_write_dirs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonical tempdir");
        let project = root.join("proj");
        let home = root.join("home");
        let extra_a = project.join("build-output");
        let extra_b = root.join("siblings").join("dist");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let spec = SandboxSpec {
            package_dir: root.join("pkg"),
            project_dir: project.clone(),
            package_name: "p".into(),
            package_version: "1.0.0".into(),
            store_root: root.join("store"),
            home_dir: home.clone(),
            tmpdir: root.join("tmpdir"),
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: vec![extra_a.clone(), extra_b.clone()],
        };
        std::fs::create_dir_all(&spec.package_dir).unwrap();
        std::fs::create_dir_all(&spec.tmpdir).unwrap();

        prepare_writable_dirs(&spec).expect("prep must succeed");

        // Builtins:
        assert!(
            !project.join(".husky").exists(),
            "dependency scripts get no git hooks directory to write"
        );
        assert!(
            !project.join(".lpm").exists(),
            "the package dirs in .lpm are granted only where an install made them"
        );
        assert!(
            !project.join("node_modules").exists(),
            "a package outside node_modules has no write access there to prepare"
        );
        assert!(home.join(".cache").exists(), "missing .cache");
        assert!(home.join(".node-gyp").exists(), "missing .node-gyp");
        assert!(home.join(".npm").exists(), "missing .npm");

        // The actual fix:
        assert!(
            extra_a.exists() && extra_a.is_dir(),
            "extra_write_dirs[0] must be pre-created: {}",
            extra_a.display()
        );
        assert!(
            extra_b.exists() && extra_b.is_dir(),
            "extra_write_dirs[1] must be pre-created even when its parent didn't exist: {}",
            extra_b.display()
        );
    }

    #[test]
    fn unsupported_remediation_uses_generic_message_on_windows() {
        // Pin the removal of the legacy Windows special case so a
        // future change has to delete this test on the way through.
        // Windows has a real backend;
        // the generic message is the right shape now that Windows reaches the
        // same surface as the other supported OSes.
        let s = unsupported_remediation("windows");
        assert!(
            s.contains("has no LPM sandbox backend"),
            "Windows must use the generic shape now that it has a backend: {s}",
        );
        assert!(
            !s.contains("isn't supported"),
            "legacy Windows-special wording must be gone: {s}",
        );
    }

    #[test]
    fn a_package_s_layout_directory_is_its_wrapper_or_nested_entry() {
        let project = Path::new("/p");
        let layout = |package: &str| package_layout_write_dir(project, Path::new(package));

        assert_eq!(
            layout("/p/.lpm/wrappers/a@1.0.0/node_modules/a"),
            Some(PathBuf::from("/p/.lpm/wrappers/a@1.0.0"))
        );
        assert_eq!(
            layout("/p/.lpm/hoisted/nested/a"),
            Some(PathBuf::from("/p/.lpm/hoisted/nested/a"))
        );
        assert_eq!(
            layout("/p/.lpm/hoisted/nested/@s/a/node_modules/b"),
            Some(PathBuf::from("/p/.lpm/hoisted/nested/@s/a"))
        );
        assert_eq!(layout("/p/.lpm/wrappers"), None);
        assert_eq!(layout("/p/node_modules/a"), None);
        assert_eq!(layout("/store/a@1.0.0"), None);
    }

    #[test]
    fn a_writable_root_holding_the_project_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let project = home.path().join(".cache").join("checkout");
        std::fs::create_dir_all(&project).unwrap();
        let mut inside_cache = sample_spec();
        inside_cache.home_dir = home.path().to_path_buf();
        inside_cache.project_dir = project;

        let error = config::validate_project_state_boundary(&inside_cache, false).unwrap_err();
        assert!(error.to_string().contains(".cache"), "{error}");
        assert!(config::validate_project_state_boundary(&inside_cache, true).is_ok());

        let mut beside = inside_cache;
        beside.home_dir = home.path().join("elsewhere");
        assert!(config::validate_project_state_boundary(&beside, false).is_ok());
        beside.extra_write_dirs = vec![home.path().join(".cache")];
        assert!(config::validate_project_state_boundary(&beside, false).is_err());
    }

    #[test]
    fn validate_spec_rejects_empty_package_name() {
        let mut s = sample_spec();
        s.package_name.clear();
        match validate_spec(&s) {
            Err(SandboxError::InvalidSpec { reason }) => {
                assert!(reason.contains("package_name"));
            }
            other => panic!("expected InvalidSpec, got {other:?}"),
        }
    }

    #[test]
    fn validate_spec_takes_only_package_roots_that_hold_no_home_project_or_store() {
        let base = sample_spec();
        let root = |path: PathBuf| {
            let mut spec = base.clone();
            spec.dependency_package_roots = vec![path];
            validate_spec(&spec)
        };

        assert!(root(base.store_root.join("v2/links")).is_ok());
        for refused in [
            PathBuf::from("/"),
            PathBuf::from("relative/links"),
            base.store_root.join("v2/../v2/links"),
            base.home_dir.clone(),
            base.project_dir.clone(),
            base.store_root.clone(),
            base.store_root.parent().unwrap().to_path_buf(),
        ] {
            assert!(
                matches!(root(refused.clone()), Err(SandboxError::InvalidSpec { .. })),
                "{} is refused as a package root",
                refused.display()
            );
        }
    }

    #[test]
    fn validate_spec_rejects_empty_package_version() {
        let mut s = sample_spec();
        s.package_version.clear();
        assert!(matches!(
            validate_spec(&s),
            Err(SandboxError::InvalidSpec { reason }) if reason.contains("package_version")
        ));
    }

    #[test]
    fn validate_spec_rejects_relative_package_dir() {
        let mut s = sample_spec();
        s.package_dir = PathBuf::from("relative/path");
        assert!(matches!(
            validate_spec(&s),
            Err(SandboxError::InvalidSpec { reason }) if reason.contains("package_dir") && reason.contains("absolute")
        ));
    }

    #[test]
    fn validate_spec_rejects_relative_project_dir() {
        let mut s = sample_spec();
        s.project_dir = PathBuf::from("./proj");
        assert!(matches!(
            validate_spec(&s),
            Err(SandboxError::InvalidSpec { reason }) if reason.contains("project_dir")
        ));
    }

    #[test]
    fn validate_spec_rejects_relative_extra_write_dir() {
        let mut s = sample_spec();
        s.extra_write_dirs.push(PathBuf::from("relative/writable"));
        assert!(matches!(
            validate_spec(&s),
            Err(SandboxError::InvalidSpec { reason }) if reason.contains("extra_write_dirs[0]")
        ));
    }

    #[test]
    fn validate_spec_rejects_a_dependency_link_that_is_relative_or_climbs_out() {
        let absolute = sample_spec().store_root.join("links");
        for link in [
            PathBuf::from("links/dependency"),
            absolute.join("..").join("dependency"),
        ] {
            let mut s = sample_spec();
            s.dependency_links.push(link.clone());
            assert!(
                matches!(
                    validate_spec(&s),
                    Err(SandboxError::InvalidSpec { reason }) if reason.contains("absolute without parent traversal")
                ),
                "{}",
                link.display()
            );
        }
        let mut s = sample_spec();
        s.dependency_links.push(absolute.join("dependency"));
        assert!(validate_spec(&s).is_ok());
    }

    #[test]
    fn validate_spec_rejects_relative_tmpdir_with_env_var_hint() {
        // Relative `tmpdir` almost always means the user's TMPDIR /
        // TMP / TEMP env var is misconfigured. Pin both the
        // rejection AND the env-var hint, so the actionable
        // remediation text doesn't get lost in a future refactor.
        // We deliberately fail loud rather than silently
        // canonicalizing a relative tmpdir, because silent
        // canonicalization would paper over the upstream env-var bug.
        let mut s = sample_spec();
        s.tmpdir = PathBuf::from("relative/tmp");
        let err = validate_spec(&s).expect_err("relative tmpdir must be rejected");
        let SandboxError::InvalidSpec { reason } = err else {
            panic!("expected InvalidSpec, got {err:?}");
        };
        assert!(
            reason.contains("tmpdir"),
            "reason must name the offending field: {reason}"
        );
        assert!(
            reason.contains("absolute"),
            "reason must say the path was non-absolute: {reason}"
        );
        // The actionable hint is the whole point of this variant:
        // without it the user sees "tmpdir must be absolute" and
        // doesn't know to look at their env vars.
        assert!(
            reason.contains("TMPDIR") || reason.contains("TMP") || reason.contains("TEMP"),
            "reason must hint at the TMPDIR / TMP / TEMP env var: {reason}"
        );
    }

    #[test]
    fn validate_spec_rejects_a_relative_or_traversing_source_folder() {
        for path in ["relative/shared", "/home/u/ws/../elsewhere"] {
            let mut spec = sample_spec();
            spec.source_read_dirs = vec![PathBuf::from(path)];
            assert!(
                matches!(validate_spec(&spec), Err(SandboxError::InvalidSpec { .. })),
                "{path}"
            );
        }
    }

    #[test]
    fn validate_spec_accepts_wellformed_input() {
        assert!(validate_spec(&sample_spec()).is_ok());
    }

    #[test]
    fn disabled_mode_returns_noop_sandbox_on_any_platform() {
        let sb = new_for_platform(sample_spec(), SandboxMode::Disabled)
            .expect("disabled mode must succeed");
        assert_eq!(sb.backend_name(), "noop");
        assert_eq!(sb.mode(), SandboxMode::Disabled);
    }

    /// Platform-portable "succeed immediately" command for noop /
    /// sandbox smoke tests. POSIX hosts have `true` on PATH;
    /// Windows ships `cmd.exe` in `%SYSTEMROOT%\System32` and we
    /// pass it through `cmd.exe /c exit 0`. Returns the program +
    /// args + minimum env passthrough required to actually run the
    /// child (Windows cmd.exe needs SYSTEMROOT/COMSPEC/WINDIR to
    /// resolve its own DLL load chain — these env vars must be passed
    /// through or the process fails to start).
    fn trivial_success_command() -> SandboxedCommand {
        let pass = |k: &str| -> (String, OsString) {
            (k.to_string(), std::env::var_os(k).unwrap_or_default())
        };
        #[cfg(unix)]
        {
            SandboxedCommand::new("true").envs_cleared([pass("PATH")])
        }
        #[cfg(windows)]
        {
            SandboxedCommand::new("cmd.exe")
                .arg("/D")
                .arg("/C")
                .arg("exit 0")
                .envs_cleared([
                    pass("PATH"),
                    pass("SYSTEMROOT"),
                    pass("COMSPEC"),
                    pass("WINDIR"),
                ])
        }
    }

    /// Platform-portable "definitely doesn't exist" program path
    /// for the spawn-failure structural test. The Unix form uses a
    /// POSIX-shaped sentinel; the Windows form uses a drive-rooted
    /// path so the OS path resolver actually treats it as absolute
    /// (a leading `/` on Windows resolves relative to the current
    /// drive's root, which is non-deterministic across hosts).
    fn nonexistent_program() -> &'static str {
        #[cfg(unix)]
        {
            "/does/not/exist/lpm-sandbox-test-probe"
        }
        #[cfg(windows)]
        {
            r"C:\does\not\exist\lpm-sandbox-test-probe.exe"
        }
    }

    #[test]
    fn noop_sandbox_runs_a_trivial_command() {
        let sb = new_for_platform(sample_spec(), SandboxMode::Disabled).unwrap();
        let mut child = sb
            .spawn(trivial_success_command())
            .expect("noop spawn must succeed");
        let status = child.wait().expect("wait");
        assert!(
            status.success(),
            "trivial success command must exit 0, got {status:?}"
        );
    }

    #[test]
    fn noop_sandbox_reports_spawn_failure_structurally() {
        let sb = new_for_platform(sample_spec(), SandboxMode::Disabled).unwrap();
        let cmd = SandboxedCommand::new(nonexistent_program());
        match sb.spawn(cmd) {
            Err(SandboxError::SpawnFailed { reason }) => {
                assert!(!reason.is_empty(), "reason must be populated");
            }
            other => panic!("expected SpawnFailed, got {other:?}"),
        }
    }

    #[test]
    fn factory_rejects_invalid_spec_for_enforcing_modes() {
        let mut s = sample_spec();
        s.package_name.clear();
        let r = new_for_platform(s, SandboxMode::Enforce);
        assert!(matches!(r, Err(SandboxError::InvalidSpec { .. })));
    }

    #[test]
    fn factory_does_not_validate_spec_for_disabled_mode() {
        // Disabled should be the one mode that always works, because
        // the escape hatch must be reachable even with a mis-built
        // spec. Validation is backend-side only.
        let mut s = sample_spec();
        s.package_name.clear();
        assert!(new_for_platform(s, SandboxMode::Disabled).is_ok());
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    #[test]
    fn factory_returns_unsupported_platform_on_unsupported_os() {
        let r = new_for_platform(sample_spec(), SandboxMode::Enforce);
        match r {
            Err(SandboxError::UnsupportedPlatform {
                platform,
                remediation,
            }) => {
                assert_eq!(platform, std::env::consts::OS);
                // single `--no-sandbox` flag.
                assert!(remediation.contains("--no-sandbox"));
                assert!(
                    !remediation.contains("--unsafe-full-env"),
                    "legacy partner flag must be gone: {remediation}",
                );
            }
            other => panic!("expected UnsupportedPlatform, got {other:?}"),
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn factory_returns_seatbelt_backend_on_macos() {
        // Behavior-level tests for spawn + containment live in the
        // `macos` module's own tests; this one asserts factory wiring.
        let sb = new_for_platform(sample_spec(), SandboxMode::Enforce)
            .expect("macOS factory must succeed");
        assert_eq!(sb.backend_name(), "seatbelt");
        assert_eq!(sb.mode(), SandboxMode::Enforce);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn factory_returns_appcontainer_backend_with_the_helper_and_refuses_without() {
        // A unit-test binary lives in `deps/`, where cargo never puts the
        // helper, so only the override can find one.
        unsafe {
            std::env::remove_var("LPM_SANDBOX_HELPER");
        }
        match new_for_platform(sample_spec(), SandboxMode::Enforce) {
            Err(SandboxError::HelperMissing { searched }) => assert_eq!(searched.len(), 1),
            Err(other) => panic!("expected HelperMissing, got {other:?}"),
            Ok(sb) => panic!("got {} without a helper", sb.backend_name()),
        }

        let helper = tempfile::NamedTempFile::new().unwrap();
        unsafe {
            std::env::set_var("LPM_SANDBOX_HELPER", helper.path());
        }
        let sb = new_for_platform(sample_spec(), SandboxMode::Enforce);
        unsafe {
            std::env::remove_var("LPM_SANDBOX_HELPER");
        }
        let sb = sb.expect("the helper the override names is used");
        assert_eq!(sb.backend_name(), "windows-appcontainer");
        assert_eq!(sb.mode(), SandboxMode::Enforce);
        assert_eq!(sb.posture(), SandboxPosture::Default);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn factory_returns_landlock_backend_on_linux() {
        // Default options give `Default` posture (V1 baseline).
        // Construction either succeeds (landlock V1 reachable) or
        // surfaces `KernelTooOld { required: "5.13" }` on hosts
        // where landlock is entirely disabled.
        match new_for_platform(sample_spec(), SandboxMode::Enforce) {
            Ok(sb) => {
                assert_eq!(sb.backend_name(), "landlock");
                assert_eq!(sb.mode(), SandboxMode::Enforce);
                // Default-default path returns `Default` posture —
                // V1 with filesystem rules only, no AccessNet.
                assert_eq!(sb.posture(), SandboxPosture::Default);
            }
            Err(
                SandboxError::KernelTooOld { required, .. }
                | SandboxError::LandlockUnavailable { required, .. },
            ) => {
                // Landlock LSM disabled or kernel below V1 floor; V1 probe failed.
                assert_eq!(required, "5.13");
            }
            Err(other) => panic!("unexpected factory error: {other:?}"),
        }
    }

    /// Every backend produced by the factory must return a sensible
    /// posture. NoopSandbox is Disabled; the real backends are Strict
    /// by default. The Degraded posture is
    /// reachable only via [`new_for_platform_with_options`] +
    /// `allow_degraded = true` on a Linux kernel < 6.7 — that path
    /// is tested in [`crate::linux::tests`].
    #[test]
    fn noop_sandbox_reports_disabled_posture() {
        let sb = new_for_platform(sample_spec(), SandboxMode::Disabled).unwrap();
        assert_eq!(sb.posture(), SandboxPosture::Disabled);
    }

    #[test]
    fn degraded_warning_line_format_is_grep_stable() {
        // Pin the exact format the install pipeline emits + log
        // scrapers parse. A whitespace / separator change here is
        // a wire-format break.
        let p = SandboxPosture::Degraded {
            kernel: "5.15.0-1063-aws".to_string(),
            abi: "v1",
            missing: "network-containment",
        };
        let line = p.degraded_warning_line().expect("Degraded → Some");
        assert_eq!(
            line,
            "warning: sandbox.degraded: kernel=5.15.0-1063-aws abi=v1 missing=network-containment policy=allow-degraded",
        );
    }

    #[test]
    fn degraded_warning_line_is_none_for_strict_and_disabled() {
        assert_eq!(SandboxPosture::Strict.degraded_warning_line(), None);
        assert_eq!(SandboxPosture::Disabled.degraded_warning_line(), None);
    }

    #[test]
    fn sandbox_options_default_is_strict_posture() {
        // The `Default` impl must reflect "don't accept degradation"
        // — installs that don't go through the config loader (eg.
        // unit tests) inherit the strict floor.
        let opts = SandboxOptions::default();
        assert!(!opts.allow_degraded);
    }

    #[test]
    fn sandbox_options_with_allow_degraded_sets_flag() {
        let opts = SandboxOptions::with_allow_degraded(true);
        assert!(opts.allow_degraded);
        let opts = SandboxOptions::with_allow_degraded(false);
        assert!(!opts.allow_degraded);
    }
}
