//! Linux landlock backend: restricts the child process's filesystem
//! access via a ruleset installed through the landlock LSM.
//!
//! # Async-signal safety
//!
//! The closure passed to [`std::os::unix::process::CommandExt::pre_exec`]
//! runs in the forked child between `fork` and `execve`. In a
//! multi-threaded parent, only the calling thread survives in the
//! child; other threads may have been holding the allocator mutex,
//! the stdio mutex, or any other userspace lock when `fork` fired.
//! Taking those locks in the child deadlocks immediately. Only
//! async-signal-safe (AS-safe) operations are legal — direct
//! syscalls, raw errno writes, integer/enum manipulation, etc.
//!
//! This backend therefore splits work across the fork boundary:
//!
//! **Parent side** (normal multi-threaded context):
//! - [`Ruleset::default`] / [`handle_access`] / [`RulesetAttr::create`] —
//!   allocates Rust-side state, makes the `landlock_create_ruleset`
//!   syscall to get the ruleset FD.
//! - Per-path `open(O_PATH | O_NOFOLLOW)` (opens `open(2)` for each allow-path)
//!   and [`Ruleset::add_rule`] (feeds each `PathBeneath` through
//!   `landlock_add_rule`). Paths that don't exist are skipped with
//!   a `tracing::debug!` advisory — parent logging is safe.
//! - The assembled [`RulesetCreated`] (which owns the ruleset FD +
//!   in-memory state) is moved into the pre_exec closure.
//!
//! **Child side** (post-fork, pre-exec, AS-safe only):
//! - [`Option::take`] to extract the captured `RulesetCreated`
//!   and `seccompiler::BpfProgram`.
//! - [`seccompiler::apply_filter`] — audited call path: two
//!   direct syscalls (`prctl(PR_SET_NO_NEW_PRIVS, 1, …)` to
//!   satisfy the unprivileged-seccomp precondition, then
//!   `syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, …)`) plus
//!   a stack-allocated `sock_fprog` pointing at the BpfProgram's
//!   `Vec<sock_filter>` backing buffer. No heap allocation in
//!   the syscall path; the kernel `copy_from_user`s the filter
//!   so we don't need to keep ownership beyond the call.
//! - [`RulesetCreated::restrict_self`] — audited call path: two
//!   direct syscalls (`prctl(PR_SET_NO_NEW_PRIVS)` and
//!   `landlock_restrict_self`) plus enum/integer field shuffles.
//!   No heap allocation, no lock acquisition.
//! - On failure, [`write_stderr_as_safe`] — raw `write(2)` to fd 2,
//!   bypassing `std::io::Stderr::lock()` which is NOT safe here.
//!   Prefixes are per-layer: `seccomp:` for the seccomp
//!   filter install, `landlock:` for the V4 ruleset install,
//!   `lpm-sandbox:` for cross-layer / dispatch failures.
//! - [`std::io::Error::from_raw_os_error`] to propagate errno —
//!   wraps an integer, does not allocate (contrast with
//!   `io::Error::new(kind, &str)` which goes through `Box<Custom>`
//!   and IS allocating).
//!
//! Crucially we do NOT `eprintln!`, `format!`, `Box::new`, or call
//! any trait method whose implementation is opaque from the
//! child's perspective. The landlock library's `restrict_self`
//! and seccompiler's `apply_filter` are the only exceptions,
//! and we've audited both source paths.
//!
//! # Kernel probe
//!
//! [`LandlockSandbox::new`] runs in the PARENT and decides which
//! posture to construct from the detected kernel version
//! ([`crate::posture_decision::decide_posture`]) and the caller's
//! [`SandboxOptions::allow_degraded`] opt-in:
//!
//! - **Strict** (default on kernels ≥ 6.7): probe landlock at ABI V4
//!   with [`landlock::CompatLevel::HardRequirement`]. On success we
//!   construct the strict backend at the highest Landlock ABI the
//!   running kernel supports (up to V9), which installs filesystem
//!   rules AND declares `AccessNet::from_all(V4)` (BindTcp + ConnectTcp)
//!   with NO `NetPort` allow rules — landlock then default-denies
//!   outbound TCP. The pre_exec closure ALSO installs the
//!   seccomp-bpf filter that denies direct
//!   `socket(AF_INET|AF_INET6, SOCK_DGRAM|SOCK_RAW)`,
//!   `socket(AF_PACKET, …)`, `socket(AF_NETLINK, …)`,
//!   `socket(AF_UNIX, …)`, and `socketpair(AF_UNIX, SOCK_DGRAM, …)`
//!   (leaving `socketpair(AF_UNIX, SOCK_STREAM, …)` allowed for Node
//!   `child_process.fork()` IPC), plus broadcast `kill(-1, *)`.
//!   On kernels ≥ 6.12 (ABI V6+), Landlock scopes abstract Unix sockets
//!   and cross-sandbox signals; on kernels ≥ 7.1 (ABI V9+), Landlock
//!   masks `AccessFs::ResolveUnix` from writable roots so pathname
//!   Unix sockets outside the sandbox domain are denied in default mode
//!   except for explicitly approved `passEnv` sockets. On V4 probe
//!   failure the kernel reported ≥ 6.7 but landlock itself isn't
//!   reachable (LSM disabled, etc.) — we surface
//!   [`SandboxError::KernelTooOld`] with `required: "6.7"`.
//! - **Degraded** (kernel < 6.7 AND `allow_degraded = true`): probe
//!   landlock at ABI V1 (filesystem-only). The construction-side
//!   succeeds when V1 is reachable; the install pipeline emits the
//!   per-install structured stderr warning via
//!   [`crate::SandboxPosture::degraded_warning_line`].
//! - **Refuse** (kernel < 6.7 AND `allow_degraded = false`, the
//!   strict default): surface `SandboxError::KernelTooOld` with
//!   `required: "6.7"` before the script ever spawns. Refusal is
//!   symmetric with the Windows path. The user's interim options are
//!   `--no-sandbox`, adding the package to `trustedDependencies`, or
//!   upgrading the kernel.
//!
//! # Enforcement guard
//!
//! If the child's `restrict_self` returns
//! [`RulesetStatus::NotEnforced`] (the landlock LSM disappeared
//! between parent probe and child fork — effectively never in
//! practice), we bail rather than run the script unsandboxed. The
//! guard keeps the security floor consistent even under the
//! hypothetical race.

#![cfg(target_os = "linux")]

use crate::landlock_rules::RuleAccess;
use crate::posture_decision::{
    PostureDecision, REQUIRED_KERNEL_FOR_FALLBACK, REQUIRED_KERNEL_FOR_STRICT, decide_posture,
    landlock_probe_failure_error, meets_v1_floor,
};
use crate::{
    Sandbox, SandboxError, SandboxMode, SandboxOptions, SandboxPosture, SandboxSpec,
    SandboxedCommand,
};
use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, PathBeneath, Ruleset,
    RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetError, RulesetStatus, Scope,
};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

/// minimum kernel version the strict posture targets.
/// V4 landed in 6.7 (January 2024) and is the first ABI that
/// carries network access rules; below this floor the backend has
/// no kernel-level mechanism to deny outbound network, so the
/// Strict posture refuses and routes the user to the named
/// remediations (degraded opt-in, `--no-sandbox`, drop back to
/// the default posture via `lpm config sandbox --set default`,
/// or kernel upgrade).
const MIN_KERNEL_VERSION_STRICT: &str = REQUIRED_KERNEL_FOR_STRICT;

/// fallback floor: V1 landed in 5.13. Used by the
/// degraded posture's V1 probe to give an honest error if even V1
/// is unreachable (landlock LSM disabled entirely).
const MIN_KERNEL_VERSION_FALLBACK: &str = REQUIRED_KERNEL_FOR_FALLBACK;

/// Strict ABI: V4 (kernel 6.7+). Adds network access
/// rules on top of V1's filesystem set; an empty
/// `AccessNet::from_all(V4)` handler with no `NetPort` allows
/// yields default-deny for both `BindTcp` and `ConnectTcp`.
const TARGET_ABI_STRICT: ABI = ABI::V4;

/// Degraded ABI: V1 (kernel 5.13+). Filesystem-only — no network
/// containment. Used only when the user has set
/// `[sandbox] allow-degraded = true` AND the detected kernel is
/// below the V4 floor.
const TARGET_ABI_FALLBACK: ABI = ABI::V1;

/// Internal posture tag the backend constructs after the kernel
/// version + landlock probe. Pinned at construction time and
/// referenced by both `build_parent_side_ruleset` (which picks the
/// ABI and decides whether to install the network handler) and the
/// `Sandbox::posture` implementation (which surfaces the enforced
/// dimensions for the install pipeline's warning + doctor surfaces).
#[derive(Debug, Clone)]
enum BackendPosture {
    /// V1 with FS rules only, no AccessNet rules. Reached when the
    /// user picked `[sandbox] mode = "default"` (or accepted the
    /// default default). FS-only, no network containment. Added so
    /// the doctor / posture surfaces can distinguish "user chose
    /// default" from "user chose strict but kernel forced fallback"
    /// (`Degraded`).
    Default,
    /// V4 with both FS rules and network handling installed. The
    /// full strict contract. Reached when the user opts
    /// into strict mode AND the kernel delivers landlock V4.
    Strict,
    /// V1 with FS rules only. Triggered when the user opts into
    /// strict mode (`deny_outbound_network = true`) BUT the kernel
    /// is below the V4 floor AND `[sandbox] allow-degraded = true`
    /// is set. The `detected_kernel` field flows into the
    /// per-install warning so users see the fallback explicitly.
    Degraded { detected_kernel: String },
}

impl BackendPosture {
    /// Highest Landlock ABI level the running kernel supports up to `ABI::V9`,
    /// clamped to at least the minimum ABI required by this posture so strict
    /// mode builds a ruleset matching the kernel and stays `FullyEnforced`.
    fn abi(&self) -> ABI {
        let min_abi = match self {
            BackendPosture::Strict => TARGET_ABI_STRICT,
            BackendPosture::Default | BackendPosture::Degraded { .. } => TARGET_ABI_FALLBACK,
        };
        let detected = detected_landlock_abi().unwrap_or(min_abi);
        if abi_rank(detected) >= abi_rank(min_abi) {
            detected
        } else {
            min_abi
        }
    }

    /// `true` iff this posture installs landlock V4's TCP-deny
    /// handler (`AccessNet::from_all(V4)` — BindTcp + ConnectTcp).
    /// Only Strict does; `Default` and `Degraded` explicitly do
    /// not.
    ///
    /// Naming: "enforces TCP" would be more precise — landlock V4
    /// doesn't cover UDP / raw / AF_PACKET / AF_NETLINK. The
    /// non-TCP coverage on Linux is layered on by the sibling
    /// predicate [`Self::installs_seccomp_filter`], which gates
    /// the seccomp-bpf install in the pre_exec
    /// closure. The two predicates always agree (both `true` for
    /// `Strict`, `false` otherwise) but live separately so the
    /// landlock-side ruleset builder
    /// ([`build_parent_side_ruleset`]) and the seccomp-side
    /// install can each gate on their own concern.
    fn enforces_network(&self) -> bool {
        matches!(self, BackendPosture::Strict)
    }

    /// `true` iff this posture installs the seccomp-bpf
    /// seccomp-bpf `socket(2)` deny filter on top of the
    /// landlock ruleset. Covers direct UDP (AF_INET/AF_INET6 +
    /// SOCK_DGRAM), raw sockets, AF_PACKET, and AF_NETLINK —
    /// the families landlock V4 doesn't reach.
    ///
    /// Only `Strict` returns `true`. `Default` and `Degraded`
    /// skip the socket matrix: `Default` allows network by
    /// design, and `Degraded` only reaches V1 (filesystem-only) —
    /// denying UDP without landlock V4's TCP deny would create a
    /// Linux strict-posture variant the upstream contract doesn't
    /// promise. Every posture still installs
    /// [`crate::seccomp::build_containment_filters`].
    ///
    /// The pre_exec closure consults this predicate to decide
    /// whether to call [`seccompiler::apply_filter`] before
    /// landlock's `restrict_self`.
    fn installs_seccomp_filter(&self) -> bool {
        matches!(self, BackendPosture::Strict)
    }
}

pub(crate) struct LandlockSandbox {
    spec: SandboxSpec,
    mode: SandboxMode,
    posture: BackendPosture,
    build_cache_isolation: bool,
    virtualize_self_process_group: bool,
}

impl LandlockSandbox {
    pub(crate) fn new(
        spec: SandboxSpec,
        mode: SandboxMode,
        options: SandboxOptions,
    ) -> Result<Self, SandboxError> {
        let build_cache_isolation = options.build_cache_isolation;
        match mode {
            SandboxMode::Enforce => {
                let posture = if options.deny_outbound_network {
                    // Strict path — the locked contract.
                    // Two-step decision: (a) pure version-based
                    // posture pick via [`decide_posture`]; (b) live
                    // landlock probe at the chosen ABI to confirm
                    // the kernel actually delivers it.
                    let detected = detect_kernel_version();
                    match decide_posture(detected, options.allow_degraded) {
                        PostureDecision::Strict => {
                            if !cached_landlock_probe_supported(
                                TARGET_ABI_STRICT,
                                /* with_network */ true,
                            ) {
                                return Err(landlock_probe_failure_error(
                                    detected,
                                    MIN_KERNEL_VERSION_STRICT,
                                    true,
                                    strict_v4_probe_failed_remediation(),
                                ));
                            }
                            BackendPosture::Strict
                        }
                        PostureDecision::Degraded { detected_kernel } => {
                            if !cached_landlock_probe_supported(
                                TARGET_ABI_FALLBACK,
                                /* with_network */ false,
                            ) {
                                let meets_floor = meets_v1_floor(&detected_kernel);
                                return Err(landlock_probe_failure_error(
                                    &detected_kernel,
                                    MIN_KERNEL_VERSION_FALLBACK,
                                    meets_floor,
                                    degraded_v1_probe_failed_remediation(),
                                ));
                            }
                            BackendPosture::Degraded { detected_kernel }
                        }
                        PostureDecision::Refuse {
                            detected_kernel,
                            required_kernel,
                        } => {
                            return Err(SandboxError::KernelTooOld {
                                detected: detected_kernel,
                                required: required_kernel.to_string(),
                                remediation: strict_remediation(),
                            });
                        }
                    }
                } else {
                    // Default path — rework.
                    // The user picked the relaxed mode (or accepted
                    // the default default). V1 floor is sufficient
                    // (filesystem rules only, no AccessNet
                    // declaration). `allow_degraded` is irrelevant
                    // here — V1 is what we'd fall back to anyway,
                    // and it's not a "degraded" state because the
                    // user didn't ask for stricter coverage.
                    //
                    // Still probe to surface a meaningful error if
                    // landlock is entirely absent (LSM disabled,
                    // kernel < 5.13). Without this, a missing-LSM
                    // host would silently produce a useless sandbox.
                    if !cached_landlock_probe_supported(
                        TARGET_ABI_FALLBACK,
                        /* with_network */ false,
                    ) {
                        let detected = detect_kernel_version();
                        return Err(landlock_probe_failure_error(
                            detected,
                            MIN_KERNEL_VERSION_FALLBACK,
                            meets_v1_floor(detected),
                            default_mode_probe_failed_remediation(),
                        ));
                    }
                    BackendPosture::Default
                };
                Ok(Self {
                    spec,
                    mode,
                    posture,
                    build_cache_isolation,
                    virtualize_self_process_group: options.virtualize_self_process_group,
                })
            }
            // Landlock has no native observe-only primitive
            // (RulesetStatus::NotEnforced / PartiallyEnforced /
            // FullyEnforced + CompatLevel::BestEffort don't model
            // "allow but log"), so we reject LogOnly honestly rather
            // than invent a pseudo-mode that would pretend to observe
            // while silently doing nothing.
            SandboxMode::LogOnly => Err(SandboxError::ModeNotSupportedOnPlatform {
                platform: "linux".to_string(),
                mode: SandboxMode::LogOnly,
                remediation: "landlock has no native observe-only primitive. \
                         To debug a sandbox false-positive, re-run \
                         with --no-sandbox. `--sandbox-log` remains available on \
                         macOS."
                    .to_string(),
            }),
            // Disabled never reaches this backend — factory routes
            // it to NoopSandbox. Defensive error symmetric with
            // the macOS backend's guard.
            SandboxMode::Disabled => Err(SandboxError::InvalidSpec {
                reason: "SandboxMode::Disabled reached LandlockSandbox — should \
                             have been routed to NoopSandbox by the factory"
                    .to_string(),
            }),
        }
    }
}

/// User-facing remediation string for the strict posture's refusal
/// (kernel < 6.7 + `allow_degraded = false`). Names all four
/// remediations so the user can pick the right one without
/// re-reading the docs.
///
/// Option (3) names `--no-sandbox` as a single flag. A fifth shortcut
/// is also available: drop back to the default posture via
/// `lpm config sandbox --set default` — for many users this is the
/// right answer because they didn't realise strict was the more
/// restrictive opt-in.
fn strict_remediation() -> String {
    "remediation options: (1) set `[sandbox] allow-degraded = true` in \
     `~/.lpm/config.toml` or `./lpm.toml` to fall back to landlock V1 \
     (filesystem-only — NO outbound TCP denial, NO UDP denial); \
     (2) add the package to `package.json > lpm > trustedDependencies` \
     to skip the sandbox for this dependency; (3) re-run with \
     `--no-sandbox` to skip the sandbox wholesale for one command; \
     (4) upgrade the host kernel to 6.7+ to get the strict posture \
     (filesystem-write containment + outbound TCP denial via landlock \
     V4+ + direct UDP / raw / AF_PACKET / AF_NETLINK / AF_UNIX socket \
     denial via seccomp-bpf, preserving `socketpair(AF_UNIX, SOCK_STREAM)` \
     IPC + V6+ signal/abstract-socket scoping on 6.12+ and V9+ pathname \
     socket restriction on 7.1+); \
     (5) run `lpm config sandbox --set default` to drop back to the \
     recommended default posture (filesystem + env containment, \
     network allowed)."
        .to_string()
}

fn strict_v4_probe_failed_remediation() -> String {
    "Landlock V4 is unavailable to this process (disabled in the kernel, \
     unsupported under emulation, or restricted by the container/LSM). \
     Run on a native host with CONFIG_SECURITY_LANDLOCK=y, drop back to \
     the default posture via `lpm config sandbox --set default`, or re-run \
     with `--no-sandbox`."
        .to_string()
}

/// Used when the user opted into degraded posture but even the V1
/// fallback probe failed (landlock LSM disabled or unavailable).
fn degraded_v1_probe_failed_remediation() -> String {
    "even the V1 (filesystem-only) fallback failed — Landlock is unavailable \
     to this process (disabled in the kernel, unsupported under emulation, or \
     restricted by the container/LSM). Run on a native host with \
     CONFIG_SECURITY_LANDLOCK=y or re-run with `--no-sandbox`."
        .to_string()
}

/// Used when the user is on the relaxed default mode but the V1
/// probe fails (landlock LSM disabled or unavailable).
fn default_mode_probe_failed_remediation() -> String {
    "Landlock is unavailable to this process (even the V1 filesystem-only \
     baseline failed to load — disabled in the kernel, unsupported under \
     emulation, or restricted by the container/LSM). Run on a native host \
     with CONFIG_SECURITY_LANDLOCK=y or re-run with `--no-sandbox`."
        .to_string()
}

impl Sandbox for LandlockSandbox {
    fn spawn(&self, cmd: SandboxedCommand) -> Result<Child, SandboxError> {
        for (index, path) in self.spec.extra_write_dirs.iter().enumerate() {
            crate::config::revalidate_effective_write_dir(path, index)?;
        }
        let mut rules = crate::landlock_rules::describe_rules_with_isolation(
            &self.spec,
            self.build_cache_isolation,
        );
        rules.extend(crate::landlock_rules::workspace_read_rules(&self.spec));
        crate::mount_aliases::refuse_state_aliases(&self.spec, &rules)?;

        let mut command = Command::new(&cmd.program);
        command.args(&cmd.args);
        if cmd.env_clear {
            command.env_clear();
        }
        for (k, v) in &cmd.envs {
            command.env(k, v);
        }
        cmd.configure_current_dir(&mut command);
        command.stdout(Stdio::from(cmd.stdout));
        command.stderr(Stdio::from(cmd.stderr));
        command.stdin(Stdio::from(cmd.stdin));
        // Matches the macOS and Noop backends — kill-tree-on-timeout
        // parity. `process_group(0)` is wired by the stdlib in its
        // own post-fork / pre-exec step and does not conflict with
        // our own `pre_exec` closure below.
        command.process_group(0);

        // Build the landlock ruleset entirely in the PARENT — see
        // the module doc for the async-signal-safety rationale. All
        // the allocating / lock-acquiring work (ruleset struct
        // construction, per-path `open(2)` via PathFd::new, per-rule
        // `landlock_add_rule` via Ruleset::add_rule) happens here in
        // normal multi-threaded context. The child's pre_exec body
        // only touches direct syscalls.
        let ruleset = build_parent_side_ruleset(&self.posture, &rules).map_err(|e| {
            SandboxError::ProfileRenderFailed {
                reason: format!("landlock ruleset build failed: {e}"),
            }
        })?;

        let seccomp_program = if self.posture.installs_seccomp_filter() {
            Some(crate::seccomp::cached_socket_deny_filter().map_err(|e| {
                SandboxError::ProfileRenderFailed {
                    reason: format!("seccomp filter build failed: {e}"),
                }
            })?)
        } else {
            None
        };

        // Secret-file overlay preparation is parent-side so path walking,
        // CString construction, and ID-map formatting never happen after
        // fork. Preparation uncertainty is fatal: treating an incomplete
        // protection set as an empty one would expose project secrets.
        let overlay_spec =
            crate::linux_secret_overlay::SecretOverlaySpec::build_for_spec(&self.spec, &rules)
                .map_err(|error| SandboxError::ProfileRenderFailed {
                    reason: format!("secret overlay preparation failed: {error}"),
                })?;
        if let Some(ref s) = overlay_spec {
            tracing::debug!(
                count = s.paths.len(),
                "secret overlay: enumerated {} project secret files for bind-mount",
                s.paths.len()
            );
        }
        let overlay_sample_paths: Vec<String> = overlay_spec
            .as_ref()
            .map(|spec| {
                spec.paths
                    .iter()
                    .take(3)
                    .map(|path| {
                        let raw = path.to_string_lossy();
                        let path_ref = std::path::Path::new(raw.as_ref());
                        path_ref
                            .strip_prefix(&self.spec.project_dir)
                            .unwrap_or(path_ref)
                            .display()
                            .to_string()
                    })
                    .collect()
            })
            .unwrap_or_default();

        // Option wrapper lets a FnMut closure consume each layer's
        // input once (via `take`) while satisfying the FnMut bound
        // `Command::pre_exec` requires. In practice the kernel only
        // invokes pre_exec once per spawn; the `take().ok_or(...)`
        // path below catches the hypothetical double-invocation.
        let mut ruleset_opt = Some(ruleset);
        let process_filters =
            crate::seccomp::cached_containment_filters(self.virtualize_self_process_group)
                .map_err(|error| SandboxError::ProfileRenderFailed {
                    reason: format!("process containment filter failed: {error}"),
                })?;
        let mut overlay_opt = overlay_spec;
        let mut stage_pipe = [-1i32; 2];
        // SAFETY: pipe2 writes two CLOEXEC file descriptors into the stack buffer.
        let has_stage_pipe = overlay_opt.is_some()
            && unsafe { libc::pipe2(stage_pipe.as_mut_ptr(), libc::O_CLOEXEC) } == 0;
        let stage_read_fd = if has_stage_pipe { stage_pipe[0] } else { -1 };
        let stage_write_fd = if has_stage_pipe { stage_pipe[1] } else { -1 };
        // Strict posture promises TCP-egress denial, so the child must
        // refuse `RulesetStatus::PartiallyEnforced` — a kernel build
        // that advertises V4 but only partially wires BindTcp/ConnectTcp
        // would otherwise silently degrade the claim. Default/Degraded
        // only depend on V1 filesystem rules and accept partial.
        let is_strict_posture = matches!(self.posture, BackendPosture::Strict);

        // SAFETY: This closure runs post-fork, pre-exec in the
        // child. The body is AS-safe: no heap allocation, no lock
        // acquisition, no `format!` / `eprintln!`. All possible
        // operations inside are either (a) direct syscalls via
        // `libc`, `landlock`, or `seccompiler`, (b) integer /
        // enum manipulation, or (c) `io::Error::from_raw_os_error`
        // which wraps an integer without allocating.
        //
        // Captured-state Drop audit:
        //   - `ruleset_opt` holds an `Option<RulesetCreated>`. We
        //     `take()` it inside the closure; `restrict_self`
        //     consumes the `RulesetCreated` by value, so its
        //     `Drop` (which closes the inherited FD via `close(2)`,
        //     AS-safe) runs INSIDE `restrict_self`'s call frame.
        //   - `process_filters` and `seccomp_program` are `&'static`
        //     references into process-lifetime `OnceLock` caches, so
        //     they are `Copy` with no `Drop` and zero per-spawn allocation.
        //   - `overlay_opt` holds an `Option<SecretOverlaySpec>` with
        //     heap-owning path and ID-map buffers. We `take()` it and
        //     immediately wrap it in `ManuallyDrop`, so both the success
        //     and fail-closed paths avoid allocator-backed destruction.
        unsafe {
            command.pre_exec(move || {
                // SAFETY: this child becomes its own group leader before any
                // inherited filter prevents group or session changes.
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }

                // ── Layer 0: NO_NEW_PRIVS (must precede unshare) ──
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    write_stderr_as_safe(
                        b"lpm-sandbox: PR_SET_NO_NEW_PRIVS failed; refusing to enter namespace\n",
                    );
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                }

                // ── Layer 0.5: resource limits (defense-in-depth DoS cap) ──
                crate::rlimits::apply_resource_limits_as_safe();

                // ── Layer 1: secret-file bind-mount overlay ──
                if let Some(spec) = overlay_opt.take() {
                    let spec = std::mem::ManuallyDrop::new(spec);
                    match crate::linux_secret_overlay::apply_secret_overlay_in_child(&spec) {
                        Ok(()) => {}
                        Err(stage) => {
                            if stage_write_fd >= 0 {
                                let code = stage.code();
                                let _ = libc::write(
                                    stage_write_fd,
                                    (&code as *const u8).cast::<libc::c_void>(),
                                    1,
                                );
                            }
                            write_stderr_as_safe(stage.diagnostic());
                            return Err(std::io::Error::from_raw_os_error(stage.errno()));
                        }
                    }
                }

                // ── Layer 2: seccomp ──
                for program in process_filters {
                    if seccompiler::apply_filter(program).is_err() {
                        return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                    }
                }
                if let Some(program) = seccomp_program {
                    match seccompiler::apply_filter(program) {
                        Ok(()) => {}
                        Err(_) => {
                            write_stderr_as_safe(b"seccomp: apply_filter failed\n");
                            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                        }
                    }
                }

                // ── Layer 3: landlock (the strict posture) ──
                let rs = match ruleset_opt.take() {
                    Some(r) => r,
                    None => {
                        write_stderr_as_safe(
                            b"lpm-sandbox: pre_exec invoked without landlock ruleset\n",
                        );
                        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
                    }
                };
                match rs.restrict_self() {
                    Ok(status) if matches!(status.ruleset, RulesetStatus::NotEnforced) => {
                        write_stderr_as_safe(
                            b"landlock: ruleset NotEnforced; refusing to run unsandboxed\n",
                        );
                        Err(std::io::Error::from_raw_os_error(libc::EPERM))
                    }
                    Ok(status)
                        if is_strict_posture
                            && !matches!(status.ruleset, RulesetStatus::FullyEnforced) =>
                    {
                        write_stderr_as_safe(
                            b"landlock: PartiallyEnforced under strict posture; refusing\n",
                        );
                        Err(std::io::Error::from_raw_os_error(libc::EPERM))
                    }
                    Ok(_) => Ok(()),
                    Err(_) => {
                        // Discard the RulesetError's Display body
                        // — formatting it would allocate. The
                        // `landlock:` prefix on stderr tells users
                        // to look at parent-side tracing for
                        // details.
                        write_stderr_as_safe(b"landlock: restrict_self failed\n");
                        Err(std::io::Error::from_raw_os_error(libc::EPERM))
                    }
                }
            });
        }

        let spawn_result = command.spawn();
        if stage_write_fd >= 0 {
            // SAFETY: parent closes its copy of the CLOEXEC pipe write end.
            unsafe { libc::close(stage_write_fd) };
        }
        let failed_overlay_stage = if stage_read_fd >= 0 {
            let mut stage_byte = 0u8;
            // SAFETY: parent reads at most 1 byte from the stage pipe if spawn failed.
            let bytes_read = if spawn_result.is_err() {
                unsafe {
                    libc::read(
                        stage_read_fd,
                        (&mut stage_byte as *mut u8).cast::<libc::c_void>(),
                        1,
                    )
                }
            } else {
                0
            };
            // SAFETY: parent closes the stage pipe read end.
            unsafe { libc::close(stage_read_fd) };
            (bytes_read == 1 && stage_byte != 0).then_some(stage_byte)
        } else {
            None
        };

        spawn_result.map_err(|e| {
            let reason = if let Some(stage_code) = failed_overlay_stage
                && !overlay_sample_paths.is_empty()
            {
                crate::linux_secret_overlay::format_secret_overlay_stage_error(
                    stage_code,
                    &overlay_sample_paths,
                    &e,
                )
            } else {
                format!("lpm-sandbox spawn failed: {e}")
            };
            SandboxError::SpawnFailed { reason }
        })
    }

    fn backend_name(&self) -> &'static str {
        "landlock"
    }

    fn mode(&self) -> SandboxMode {
        self.mode
    }

    fn posture(&self) -> SandboxPosture {
        match &self.posture {
            BackendPosture::Default => SandboxPosture::Default,
            BackendPosture::Strict => SandboxPosture::Strict,
            BackendPosture::Degraded { detected_kernel } => SandboxPosture::Degraded {
                kernel: detected_kernel.clone(),
                abi: "v1",
                missing: "network-containment",
            },
        }
    }
}

fn cached_landlock_probe_supported(abi: ABI, with_network: bool) -> bool {
    use std::sync::OnceLock;

    if with_network && abi == TARGET_ABI_STRICT {
        static STRICT_SUPPORTED: OnceLock<bool> = OnceLock::new();
        *STRICT_SUPPORTED.get_or_init(|| probe_landlock_at(abi, true).is_ok())
    } else if !with_network && abi == TARGET_ABI_FALLBACK {
        static FALLBACK_SUPPORTED: OnceLock<bool> = OnceLock::new();
        *FALLBACK_SUPPORTED.get_or_init(|| probe_landlock_at(abi, false).is_ok())
    } else {
        probe_landlock_at(abi, with_network).is_ok()
    }
}

fn abi_rank(abi: ABI) -> u8 {
    match abi {
        ABI::Unsupported => 0,
        ABI::V1 => 1,
        ABI::V2 => 2,
        ABI::V3 => 3,
        ABI::V4 => 4,
        ABI::V5 => 5,
        ABI::V6 => 6,
        ABI::V7 => 7,
        ABI::V8 => 8,
        ABI::V9 => 9,
        ABI::V10 => 10,
        _ => u8::MAX,
    }
}

pub(crate) fn detected_landlock_abi() -> Option<ABI> {
    use std::sync::OnceLock;

    static DETECTED: OnceLock<Option<ABI>> = OnceLock::new();
    *DETECTED.get_or_init(|| {
        for candidate in [
            ABI::V9,
            ABI::V8,
            ABI::V7,
            ABI::V6,
            ABI::V5,
            ABI::V4,
            ABI::V3,
            ABI::V2,
            ABI::V1,
        ] {
            let with_network = abi_rank(candidate) >= abi_rank(ABI::V4);
            if probe_landlock_at(candidate, with_network).is_ok() {
                return Some(candidate);
            }
        }
        None
    })
}

/// Parent-side landlock probe at a specific ABI. Builds a
/// HardRequirement ruleset declaring the FS + (optionally) network
/// access classes the constructed sandbox will install. Used by
/// [`LandlockSandbox::new`] AFTER [`decide_posture`] picks which ABI
/// to target — the probe confirms the kernel actually delivers
/// landlock at that level (the version string can be spoofed or
/// reported correctly while the LSM is disabled in the build).
fn probe_landlock_at(abi: ABI, with_network: bool) -> Result<(), RulesetError> {
    let mut builder = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi))?;
    if with_network {
        builder = builder.handle_access(AccessNet::from_all(abi))?;
    }
    if abi_rank(abi) >= abi_rank(ABI::V6) {
        builder = builder.scope(Scope::AbstractUnixSocket | Scope::Signal)?;
    }
    let _ruleset = builder.create()?;
    Ok(())
}

/// Build the landlock ruleset in the parent before `fork()` so the
/// post-fork `pre_exec` hook only calls `restrict_self` (async-signal-safe).
fn build_parent_side_ruleset(
    posture: &BackendPosture,
    rules: &[(std::path::PathBuf, RuleAccess)],
) -> Result<RulesetCreated, RulesetError> {
    let abi = posture.abi();
    let rw = AccessFs::from_all(abi);
    let mut builder = Ruleset::default().handle_access(rw)?;
    if posture.enforces_network() {
        // Declaring AccessNet with no NetPort allow rules default-denies all
        // outbound TCP connect and bind calls.
        builder = builder.handle_access(AccessNet::from_all(ABI::V4))?;
    }
    if abi_rank(abi) >= abi_rank(ABI::V6) {
        builder = builder.scope(Scope::AbstractUnixSocket | Scope::Signal)?;
    }
    let mut ruleset = builder.create()?;
    let writable_roots: Vec<std::path::PathBuf> = rules
        .iter()
        .filter(|(_, access)| access.is_writable())
        .map(|(path, _)| lpm_common::canonical_identity(path))
        .collect();
    for (path, access) in rules {
        let target_path: std::borrow::Cow<'_, std::path::Path> =
            if *access == RuleAccess::ResolveUnix {
                if posture.enforces_network() {
                    continue;
                }
                match resolve_approved_unix_socket_path(path, &writable_roots) {
                    Ok(resolved) => std::borrow::Cow::Owned(resolved),
                    Err(reason) => {
                        tracing::warn!(
                            "lifecycle scripts can't reach the approved socket {}: {reason}",
                            path.display()
                        );
                        continue;
                    }
                }
            } else {
                std::borrow::Cow::Borrowed(path.as_path())
            };
        use std::os::unix::fs::OpenOptionsExt;
        let fd = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&*target_path)
        {
            Ok(fd) => fd,
            Err(e) => {
                if *access == RuleAccess::ResolveUnix {
                    tracing::warn!(
                        "lifecycle scripts can't reach the approved socket {}: {e}",
                        path.display()
                    );
                } else {
                    tracing::debug!("landlock: skip {} ({e})", path.display());
                }
                continue;
            }
        };
        let metadata = match fd.metadata() {
            Ok(metadata) if !metadata.file_type().is_symlink() => metadata,
            _ => continue,
        };
        let is_file = !metadata.is_dir();
        let access_bits = rule_access_bits(*access, abi, is_file);
        // Skipping empty access sets avoids EINVAL from landlock_add_rule
        // (e.g., ReadDir-only List rules on files or ResolveUnix on ABI < V9).
        if access_bits.is_empty() {
            continue;
        }
        ruleset = ruleset.add_rule(PathBeneath::new(fd, access_bits))?;
    }
    Ok(ruleset)
}

/// Resolve an approved Unix socket path for Landlock `ResolveUnix` while
/// refusing relative paths or any symlink hop under script-writable directories.
fn resolve_approved_unix_socket_path(
    socket: &std::path::Path,
    writable_roots: &[std::path::PathBuf],
) -> Result<std::path::PathBuf, String> {
    if !socket.is_absolute() {
        return Err("only an absolute path names a socket".to_owned());
    }
    const MAXSYMLINKS: usize = 40;
    enum PathStep {
        Root,
        Parent,
        Normal(std::ffi::OsString),
        RequireDir,
    }

    fn push_front_components(
        queue: &mut std::collections::VecDeque<PathStep>,
        path: &std::path::Path,
    ) {
        if path != std::path::Path::new("/")
            && std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).ends_with(b"/")
        {
            queue.push_front(PathStep::RequireDir);
        }
        for component in path.components().rev() {
            match component {
                std::path::Component::RootDir => queue.push_front(PathStep::Root),
                std::path::Component::ParentDir => queue.push_front(PathStep::Parent),
                std::path::Component::CurDir => queue.push_front(PathStep::RequireDir),
                std::path::Component::Normal(name) => {
                    queue.push_front(PathStep::Normal(name.to_os_string()));
                }
                std::path::Component::Prefix(_) => {}
            }
        }
    }

    let mut remaining = std::collections::VecDeque::new();
    push_front_components(&mut remaining, socket);

    let mut resolved = std::path::PathBuf::from("/");
    let mut is_dir = true;
    let mut symlinks_followed = 0usize;

    while let Some(step) = remaining.pop_front() {
        match step {
            PathStep::Root => {
                resolved = std::path::PathBuf::from("/");
                is_dir = true;
            }
            PathStep::Parent => {
                if !is_dir {
                    return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR).to_string());
                }
                resolved.pop();
                is_dir = true;
            }
            PathStep::RequireDir => {
                if !is_dir {
                    return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR).to_string());
                }
            }
            PathStep::Normal(name) => {
                if !is_dir {
                    return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR).to_string());
                }
                resolved.push(&name);
                let metadata =
                    std::fs::symlink_metadata(&resolved).map_err(|error| error.to_string())?;
                if metadata.file_type().is_symlink() {
                    if writable_roots.iter().any(|root| resolved.starts_with(root)) {
                        return Err(format!(
                            "it resolves through {}, a link lifecycle scripts can change",
                            resolved.display()
                        ));
                    }
                    symlinks_followed += 1;
                    if symlinks_followed > MAXSYMLINKS {
                        return Err(std::io::Error::from_raw_os_error(libc::ELOOP).to_string());
                    }
                    let target =
                        std::fs::read_link(&resolved).map_err(|error| error.to_string())?;
                    resolved.pop();
                    push_front_components(&mut remaining, &target);
                } else {
                    is_dir = metadata.is_dir();
                }
            }
        }
    }

    Ok(resolved)
}

fn rule_access_bits(access: RuleAccess, abi: ABI, is_file: bool) -> BitFlags<AccessFs> {
    let valid = if is_file {
        AccessFs::from_file(abi)
    } else {
        AccessFs::from_all(abi)
    };
    match access {
        RuleAccess::Read => valid & AccessFs::from_read(abi),
        RuleAccess::ReadWrite => valid & !AccessFs::ResolveUnix,
        RuleAccess::List => valid & AccessFs::ReadDir,
        RuleAccess::ResolveUnix => {
            if abi_rank(abi) >= abi_rank(ABI::V9) {
                valid & AccessFs::ResolveUnix
            } else {
                BitFlags::empty()
            }
        }
    }
}

/// Async-signal-safe stderr write. Bypasses [`std::io::Stderr::lock`]
/// (which holds a userspace mutex and deadlocks post-fork in
/// multi-threaded processes) by issuing a direct `write(2)` to fd 2.
///
/// A short write is retried. Errors are ignored because there is no
/// meaningful recovery at the pre_exec-failure call site.
#[inline]
fn write_stderr_as_safe(msg: &'static [u8]) {
    // SAFETY: fd 2 is guaranteed open by the stdlib at process
    // start and our Command configuration doesn't close it. `msg`
    // is a static byte slice, so the pointer and length are valid
    // for the duration of the call. `libc::write` is AS-safe.
    let mut written = 0usize;
    while written < msg.len() {
        // SAFETY: fd 2 remains open, and this suffix points to
        // `msg.len() - written` valid static bytes.
        let count = unsafe {
            libc::write(
                2,
                msg[written..].as_ptr() as *const libc::c_void,
                msg.len() - written,
            )
        };
        if count <= 0 {
            return;
        }
        written += count as usize;
    }
}

/// Best-effort kernel version probe for the [`SandboxError::KernelTooOld`]
/// denial message. Reads `/proc/sys/kernel/osrelease` once per process and
/// caches the trimmed string. Falls back to `"unknown"`.
fn detect_kernel_version() -> &'static str {
    use std::sync::OnceLock;

    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION
        .get_or_init(|| {
            std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map_or_else(|_| "unknown".to_string(), |s| s.trim().to_string())
        })
        .as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SandboxMode, SandboxOptions, SandboxStdio, SandboxedCommand, new_for_platform};
    use std::path::PathBuf;

    fn realistic_spec() -> SandboxSpec {
        let home = dirs::home_dir().expect("home dir for test");
        let tmp = std::env::var_os("TMPDIR").map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
        SandboxSpec {
            package_dir: home.join(".lpm/store/testpkg@0.1.0"),
            project_dir: home.join("lpm-sandbox-test-project"),
            package_name: "testpkg".into(),
            package_version: "0.1.0".into(),
            store_root: home.join(".lpm/store"),
            home_dir: home,
            tmpdir: tmp,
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
    fn new_rejects_logonly_with_mode_specific_error() {
        // Linux refuses LogOnly with a ModeNotSupportedOnPlatform
        // error whose remediation names `--no-sandbox` as the
        // workaround. This test runs regardless of kernel support —
        // the mode check happens BEFORE the posture decision so users
        // on old kernels get the same clear message.
        match LandlockSandbox::new(
            realistic_spec(),
            SandboxMode::LogOnly,
            SandboxOptions::default(),
        ) {
            Err(SandboxError::ModeNotSupportedOnPlatform {
                platform,
                mode,
                remediation,
            }) => {
                assert_eq!(platform, "linux");
                assert_eq!(mode, SandboxMode::LogOnly);
                assert!(
                    remediation.contains("--no-sandbox"),
                    "remediation must name the interim workaround: {remediation}"
                );
                assert!(
                    !remediation.contains("--unsafe-full-env"),
                    "legacy partner flag must be gone: {remediation}",
                );
                assert!(
                    remediation.contains("macOS"),
                    "remediation should mention --sandbox-log is available on macOS"
                );
            }
            Ok(_) => panic!("LogOnly on Linux must be rejected by LandlockSandbox::new"),
            Err(other) => panic!("expected ModeNotSupportedOnPlatform, got {other:?}"),
        }
    }

    #[test]
    fn new_rejects_disabled_mode_defensively() {
        // Symmetric with the macOS backend guard. Factory should
        // never route Disabled here; if it does, bail with a clear
        // error instead of silently installing an unnecessary
        // landlock ruleset.
        match LandlockSandbox::new(
            realistic_spec(),
            SandboxMode::Disabled,
            SandboxOptions::default(),
        ) {
            Err(SandboxError::InvalidSpec { reason }) => {
                assert!(reason.contains("Disabled"));
                assert!(reason.contains("NoopSandbox"));
            }
            Ok(_) => panic!("Disabled mode must be rejected by LandlockSandbox::new"),
            Err(other) => panic!("expected InvalidSpec, got {other:?}"),
        }
    }

    #[test]
    fn new_default_options_returns_default_posture() {
        // default options give the
        // relaxed default — V1 baseline, no AccessNet rules. The
        // kernel-version probe still runs (V1 floor) so this test
        // can fail with `KernelTooOld { required: "5.13" }` only on
        // hosts where landlock is entirely disabled.
        match LandlockSandbox::new(
            realistic_spec(),
            SandboxMode::Enforce,
            SandboxOptions::default(),
        ) {
            Ok(sb) => {
                assert_eq!(sb.backend_name(), "landlock");
                assert_eq!(sb.posture(), SandboxPosture::Default);
            }
            Err(
                SandboxError::KernelTooOld { required, .. }
                | SandboxError::LandlockUnavailable { required, .. },
            ) => {
                // Landlock LSM disabled or unavailable; V1 probe failed.
                assert_eq!(required, MIN_KERNEL_VERSION_FALLBACK);
            }
            Err(other) => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn new_strict_either_succeeds_or_surfaces_kernel_too_old() {
        // strict path: `deny_outbound_network = true`
        // engages V4 with AccessNet rules. On a host at or above
        // kernel 6.7, construction succeeds with `Strict` posture.
        // On a host below 6.7 (and `allow_degraded = false`), the
        // backend surfaces `KernelTooOld { required: "6.7" }` with
        // a remediation block naming the four named recourses.
        let options = SandboxOptions {
            deny_outbound_network: true,
            ..SandboxOptions::default()
        };
        match LandlockSandbox::new(realistic_spec(), SandboxMode::Enforce, options) {
            Ok(sb) => {
                assert_eq!(sb.backend_name(), "landlock");
                assert_eq!(sb.posture(), SandboxPosture::Strict);
            }
            Err(SandboxError::KernelTooOld {
                detected,
                required,
                remediation,
            }) => {
                assert_eq!(required, MIN_KERNEL_VERSION_STRICT);
                assert!(!detected.is_empty());
                // single `--no-sandbox` flag.
                assert!(
                    remediation.contains("--no-sandbox"),
                    "remediation must name the escape hatch: {remediation}"
                );
                assert!(
                    !remediation.contains("--unsafe-full-env"),
                    "legacy partner flag must be gone: {remediation}",
                );
                assert!(
                    remediation.contains("allow-degraded"),
                    "remediation must name the degraded-posture opt-in: {remediation}"
                );
                assert!(
                    remediation.contains("trustedDependencies"),
                    "remediation must name the per-package trust escape: {remediation}"
                );
                // the wizard shortcut also lives
                // in the remediation now.
                assert!(
                    remediation.contains("lpm config sandbox"),
                    "remediation must name the wizard shortcut: {remediation}"
                );
            }
            Err(SandboxError::LandlockUnavailable {
                detected,
                required,
                remediation,
            }) => {
                assert_eq!(required, MIN_KERNEL_VERSION_STRICT);
                assert!(!detected.is_empty());
                assert!(
                    remediation.contains("--no-sandbox"),
                    "remediation must name the escape hatch: {remediation}"
                );
            }
            Err(other) => panic!("unexpected error variant: {other:?}"),
        }
    }

    /// on a Linux host below the 6.7 floor AND with
    /// strict requested, the `allow_degraded = true` opt-in must
    /// produce a V1 (filesystem-only) sandbox with
    /// [`SandboxPosture::Degraded`]. On a host at or above 6.7 the
    /// opt-in is a no-op — the backend still returns Strict.
    #[test]
    fn new_strict_with_allow_degraded_returns_degraded_on_old_kernels_strict_on_new() {
        let options = SandboxOptions {
            deny_outbound_network: true,
            allow_degraded: true,
            build_cache_isolation: false,
            virtualize_self_process_group: false,
        };
        match LandlockSandbox::new(realistic_spec(), SandboxMode::Enforce, options) {
            Ok(sb) => {
                assert_eq!(sb.backend_name(), "landlock");
                match sb.posture() {
                    SandboxPosture::Strict => {
                        // CI runner at 6.7+ — opt-in is a no-op.
                    }
                    SandboxPosture::Degraded {
                        kernel,
                        abi,
                        missing,
                    } => {
                        assert!(!kernel.is_empty());
                        assert_eq!(abi, "v1");
                        assert_eq!(missing, "network-containment");
                    }
                    other => panic!("unexpected posture from landlock backend: {other:?}"),
                }
            }
            Err(
                SandboxError::KernelTooOld { required, .. }
                | SandboxError::LandlockUnavailable { required, .. },
            ) => {
                assert!(
                    required == MIN_KERNEL_VERSION_FALLBACK
                        || required == MIN_KERNEL_VERSION_STRICT
                );
            }
            Err(other) => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn detect_kernel_version_returns_nonempty_on_linux() {
        let v = detect_kernel_version();
        assert!(!v.is_empty());
    }

    #[test]
    fn build_parent_side_ruleset_tolerates_missing_optional_paths() {
        // The rules include `/tmp/nonexistent-blahblahblah-extras`
        // (via extra_write_dirs) which must be SKIPPED rather than
        // causing the whole ruleset build to fail. Regression guard
        // for the AS-safety rewrite: the skip logic lives parent-side
        // and must stay there.
        let mut spec = realistic_spec();
        spec.extra_write_dirs
            .push(PathBuf::from("/tmp/lpm-sandbox-chunk3-nonexistent-path"));
        // If the kernel doesn't have landlock at the strict V4 ABI,
        // construction via the LandlockSandbox::new path would route
        // through `decide_posture` + the probe layer first. The
        // `build_parent_side_ruleset` test below exercises the
        // post-decision rule-build path against both postures so we
        // cover the Strict-V4 + network-handler shape AND the
        // Degraded-V1 filesystem-only shape regardless of host
        // kernel availability.
        for posture in [
            BackendPosture::Strict,
            BackendPosture::Degraded {
                detected_kernel: "5.15.0-test".to_string(),
            },
        ] {
            let rules = crate::landlock_rules::describe_rules_with_isolation(&spec, false);
            match build_parent_side_ruleset(&posture, &rules) {
                Ok(_) => {} // ruleset built, missing extra was skipped
                Err(e) => {
                    // Only acceptable error: the kernel doesn't support
                    // landlock at this ABI, which presents as a
                    // handle_access / create() failure. Any other
                    // error is a regression.
                    let msg = format!("{e}");
                    assert!(
                        msg.contains("create")
                            || msg.contains("handle_access")
                            || msg.contains("HandleAccesses"),
                        "unexpected build_parent_side_ruleset error for posture {posture:?}: {msg}",
                    );
                }
            }
        }
    }

    #[test]
    fn a_listing_rule_on_what_is_now_a_file_is_skipped_rather_than_refused() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("was-a-directory");
        std::fs::write(&file, "x").unwrap();
        assert!(rule_access_bits(RuleAccess::List, ABI::V4, true).is_empty());
        let rules = vec![(file, RuleAccess::List)];

        for posture in [
            BackendPosture::Strict,
            BackendPosture::Degraded {
                detected_kernel: "5.15.0-test".to_string(),
            },
        ] {
            if let Err(error) = build_parent_side_ruleset(&posture, &rules) {
                // A kernel without Landlock at this ABI fails before any rule.
                let message = error.to_string();
                assert!(
                    message.contains("create")
                        || message.contains("handle_access")
                        || message.contains("HandleAccesses"),
                    "{posture:?}: {message}"
                );
            }
        }
    }

    #[test]
    fn spawns_a_trivial_benign_command_under_enforce() {
        let project = tempfile::tempdir().expect("project tempdir");
        let mut spec = realistic_spec();
        spec.project_dir = project.path().to_path_buf();
        let sb = match new_for_platform(spec, SandboxMode::Enforce) {
            Ok(sb) => sb,
            Err(SandboxError::KernelTooOld { .. } | SandboxError::LandlockUnavailable { .. }) => {
                return;
            }
            Err(e) => panic!("factory failed: {e:?}"),
        };
        let cmd = SandboxedCommand::new("/usr/bin/true").envs_cleared([("PATH", "/usr/bin:/bin")]);
        let mut child = sb.spawn(cmd).expect("spawn under enforce");
        let status = child.wait().expect("wait");
        assert!(status.success(), "/usr/bin/true under landlock must exit 0");
    }

    #[test]
    fn default_posture_scripts_get_no_io_uring_and_cannot_inject_terminal_input() {
        // seccomp matches syscall arguments, not the descriptor's type, so
        // TIOCSTI on fd 0 (here /dev/null) fails with EPERM only when the
        // filter is installed; without it the kernel answers ENOTTY.
        let project = tempfile::tempdir().expect("project tempdir");
        let mut spec = realistic_spec();
        spec.project_dir = project.path().to_path_buf();
        let sb = match new_for_platform(spec, SandboxMode::Enforce) {
            Ok(sb) => sb,
            Err(SandboxError::KernelTooOld { .. } | SandboxError::LandlockUnavailable { .. }) => {
                return;
            }
            Err(e) => panic!("factory failed: {e:?}"),
        };
        // x32's own `ioctl` entry, 514, which a rule on the x86_64 number
        // never sees; a kernel without x32 would answer ENOSYS, not EPERM.
        #[cfg(target_arch = "x86_64")]
        let x32_probe = format!(
            "if libc.syscall({x32_ioctl}, 0, {tiocsti}, ctypes.byref(byte)) != -1: sys.exit(5)\n\
             if ctypes.get_errno() != errno.EPERM: sys.exit(6)\n",
            x32_ioctl = 0x4000_0000 | 514,
            tiocsti = libc::TIOCSTI,
        );
        #[cfg(not(target_arch = "x86_64"))]
        let x32_probe = String::new();
        let probe = format!(
            "import ctypes, ctypes.util, errno, sys\n\
             libc = ctypes.CDLL(ctypes.util.find_library('c'), use_errno=True)\n\
             params = ctypes.create_string_buffer(120)\n\
             if libc.syscall({io_uring_setup}, 4, params) >= 0: sys.exit(1)\n\
             if ctypes.get_errno() != errno.ENOSYS: sys.exit(2)\n\
             byte = ctypes.c_char(b'x')\n\
             {x32_probe}\
             if libc.ioctl(0, {tiocsti}, ctypes.byref(byte)) != -1: sys.exit(3)\n\
             sys.exit(0 if ctypes.get_errno() == errno.EPERM else 4)\n",
            io_uring_setup = libc::SYS_io_uring_setup,
            tiocsti = libc::TIOCSTI,
        );
        let mut cmd = SandboxedCommand::new("/usr/bin/python3")
            .arg("-I")
            .arg("-c")
            .arg(probe)
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stdin = SandboxStdio::Null;
        let status = sb.spawn(cmd).expect("spawn").wait().expect("wait");
        assert_eq!(
            status.code(),
            Some(0),
            "1: io_uring_setup created a ring; 2: it failed with an errno other than \
             ENOSYS; 3: TIOCSTI succeeded; 4: TIOCSTI was not refused by the filter; \
             5: the x32 ioctl succeeded; 6: it was not refused by the filter"
        );
    }

    #[test]
    fn regular_file_rules_exclude_directory_only_access_rights() {
        let read = rule_access_bits(RuleAccess::Read, ABI::V4, true);
        let read_write = rule_access_bits(RuleAccess::ReadWrite, ABI::V4, true);

        assert_eq!(read, AccessFs::Execute | AccessFs::ReadFile);
        assert_eq!(read_write, AccessFs::from_file(ABI::V4));
        assert!(!read_write.contains(AccessFs::ReadDir));
        assert!(!read_write.contains(AccessFs::RemoveDir));
        assert!(!read_write.contains(AccessFs::MakeDir));
        assert!(!read_write.contains(AccessFs::Refer));
    }

    #[test]
    fn directory_rules_keep_full_requested_access_rights() {
        assert_eq!(
            rule_access_bits(RuleAccess::Read, ABI::V4, false),
            AccessFs::from_read(ABI::V4)
        );
        assert_eq!(
            rule_access_bits(RuleAccess::ReadWrite, ABI::V4, false),
            AccessFs::from_all(ABI::V4)
        );
    }

    #[test]
    fn enforces_deny_on_read_outside_allow_list() {
        // Forbidden target MUST live at a path no sandbox rule
        // covers. `tempfile::tempdir()` on Linux defaults under
        // `/tmp/.tmpXXX/`, which IS in the allow list (the sandbox
        // deliberately permits `/tmp` by design, see compat_greens'
        // `tmp_scratch_write_shape_succeeds`). Using `/tmp`-rooted
        // probes here would test the sandbox's CORRECT /tmp
        // permission rather than its deny-default — the
        // Linux CI surfaced exactly this false-failure.
        // Use `/var/tmp/lpm-probe-<pid>/` instead, and pin this test's
        // sandbox tmpdir to `/tmp` even when the outer test runner
        // exports `TMPDIR=/var/tmp`. That keeps the probe outside the
        // generated rule set while still using a normal writable
        // POSIX scratch directory.
        let probe_dir = PathBuf::from("/var/tmp")
            .join(format!("lpm-sandbox-read-probe-{}", std::process::id()));
        std::fs::create_dir_all(&probe_dir).unwrap();
        let secret = probe_dir.join("secret.txt");
        std::fs::write(&secret, b"TOP SECRET").unwrap();
        let mut spec = realistic_spec();
        let project = tempfile::tempdir().expect("project tempdir");
        spec.project_dir = project.path().to_path_buf();
        spec.tmpdir = PathBuf::from("/tmp");
        let sb = match new_for_platform(spec, SandboxMode::Enforce) {
            Ok(sb) => sb,
            Err(SandboxError::KernelTooOld { .. } | SandboxError::LandlockUnavailable { .. }) => {
                let _ = std::fs::remove_dir_all(&probe_dir);
                return;
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(&probe_dir);
                panic!("factory failed: {e:?}");
            }
        };

        let mut cmd = SandboxedCommand::new("/bin/cat")
            .arg(&secret)
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stdout = SandboxStdio::Null;
        cmd.stderr = SandboxStdio::Null;
        let mut child = sb.spawn(cmd).expect("spawn");
        let status = child.wait().expect("wait");
        let _ = std::fs::remove_dir_all(&probe_dir);
        assert!(
            !status.success(),
            "landlock must deny reading an out-of-list path — status {status:?}"
        );
    }

    #[test]
    fn allows_write_into_package_dir_under_enforce() {
        let td = tempfile::tempdir().unwrap();
        let pkg_dir = td.path().join("store").join("pkg@1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let project_dir = td.path().join("proj");
        std::fs::create_dir_all(&project_dir).unwrap();
        let home = dirs::home_dir().expect("home");

        let spec = SandboxSpec {
            package_dir: pkg_dir.clone(),
            project_dir,
            package_name: "pkg".into(),
            package_version: "1.0.0".into(),
            store_root: td.path().join("store"),
            home_dir: home,
            tmpdir: PathBuf::from("/tmp"),
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: Vec::new(),
        };
        let sb = match new_for_platform(spec, SandboxMode::Enforce) {
            Ok(sb) => sb,
            Err(SandboxError::KernelTooOld { .. } | SandboxError::LandlockUnavailable { .. }) => {
                return;
            }
            Err(e) => panic!("factory failed: {e:?}"),
        };

        let mut cmd = SandboxedCommand::new("/bin/sh")
            .arg("-c")
            .arg("echo hi > marker")
            .current_dir(&pkg_dir)
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stdout = SandboxStdio::Null;
        cmd.stderr = SandboxStdio::Null;
        let mut child = sb.spawn(cmd).expect("spawn");
        let status = child.wait().expect("wait");
        assert!(
            status.success(),
            "write into package_dir under landlock must succeed, got {status:?}"
        );
        assert!(pkg_dir.join("marker").exists());
    }

    #[test]
    fn denies_write_outside_allow_list_under_enforce() {
        let td = tempfile::tempdir().unwrap();
        let pkg_dir = td.path().join("store").join("pkg@1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let project_dir = td.path().join("proj");
        std::fs::create_dir_all(&project_dir).unwrap();
        // `forbidden` MUST live at a path no sandbox rule covers.
        // `td` is under `/tmp/.tmpXXX/` on Linux; `/tmp` is in the
        // RW allow list by design, so a `td`-rooted target would
        // be correctly PERMITTED and this test would false-fail.
        // Use `/var/tmp/...` — a real POSIX scratch dir not under
        // any rule — to exercise actual deny-default enforcement.
        let forbidden = PathBuf::from("/var/tmp").join(format!(
            "lpm-sandbox-write-probe-{}.txt",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&forbidden); // ensure pristine
        let home = dirs::home_dir().expect("home");

        let spec = SandboxSpec {
            package_dir: pkg_dir.clone(),
            project_dir,
            package_name: "pkg".into(),
            package_version: "1.0.0".into(),
            store_root: td.path().join("store"),
            home_dir: home,
            tmpdir: PathBuf::from("/tmp"),
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: Vec::new(),
        };
        let sb = match new_for_platform(spec, SandboxMode::Enforce) {
            Ok(sb) => sb,
            Err(SandboxError::KernelTooOld { .. } | SandboxError::LandlockUnavailable { .. }) => {
                return;
            }
            Err(e) => panic!("factory failed: {e:?}"),
        };

        let mut cmd = SandboxedCommand::new("/bin/sh")
            .arg("-c")
            .arg(format!("echo leak > {}", forbidden.display()))
            .current_dir(&pkg_dir)
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stdout = SandboxStdio::Null;
        cmd.stderr = SandboxStdio::Null;
        let mut child = sb.spawn(cmd).expect("spawn");
        let status = child.wait().expect("wait");
        assert!(
            !status.success(),
            "landlock must deny writes outside the allow list — status {status:?}"
        );
        assert!(
            !forbidden.exists(),
            "sandbox escape: forbidden file was created"
        );
    }

    #[test]
    fn rule_access_bits_masks_resolve_unix_from_readwrite_and_grants_it_only_for_resolve_unix() {
        let rw_dir = rule_access_bits(RuleAccess::ReadWrite, ABI::V9, false);
        assert!(!rw_dir.contains(AccessFs::ResolveUnix));
        assert!(rw_dir.contains(AccessFs::WriteFile));

        let resolve_file = rule_access_bits(RuleAccess::ResolveUnix, ABI::V9, true);
        assert_eq!(resolve_file, BitFlags::from(AccessFs::ResolveUnix));

        let resolve_v4 = rule_access_bits(RuleAccess::ResolveUnix, ABI::V4, true);
        assert!(resolve_v4.is_empty());
    }

    #[test]
    fn isolated_strict_sandbox_creates_gyp_scratch_dir_and_allows_cache_to_package_rename() {
        let td = tempfile::tempdir().unwrap();
        let store_root = td.path().join("store");
        let links = store_root.join("v3").join("links");
        let pkg_key = links.join("native-addon@1.0.0+aaaa");
        let pkg_dir = pkg_key.join("node_modules").join("native-addon");
        let dep_key = links.join("node-addon-api@7.1.1+bbbb");
        let dep_dir = dep_key.join("node_modules").join("node-addon-api");
        let project_dir = td.path().join("proj");
        let home = td.path().join("home");
        let tmp = td.path().join("tmp");
        for dir in [&pkg_dir, &dep_dir, &project_dir, &home, &tmp] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(pkg_dir.join("binding.gyp"), "{}").unwrap();
        std::fs::write(dep_dir.join("node_addon_api.gyp"), "{}").unwrap();
        let scratch_dir = pkg_key
            .canonicalize()
            .unwrap()
            .join("node-addon-api@7.1.1+bbbb");

        let spec = SandboxSpec {
            package_dir: pkg_dir.clone(),
            project_dir,
            package_name: "native-addon".into(),
            package_version: "1.0.0".into(),
            store_root,
            home_dir: home.clone(),
            tmpdir: tmp,
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: vec![dep_dir],
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: Vec::new(),
        };
        crate::prepare_writable_dirs(&spec).unwrap();
        let sb = match crate::new_for_platform_with_options(
            spec.clone(),
            SandboxMode::Enforce,
            SandboxOptions {
                allow_degraded: false,
                deny_outbound_network: true,
                build_cache_isolation: true,
                ..SandboxOptions::default()
            },
        ) {
            Ok(sb) => sb,
            Err(SandboxError::KernelTooOld { .. } | SandboxError::LandlockUnavailable { .. }) => {
                return;
            }
            Err(e) => panic!("factory failed: {e:?}"),
        };
        assert!(
            scratch_dir.is_dir(),
            "isolated build must still pre-create gyp scratch dir"
        );

        let mut cmd = SandboxedCommand::new("/bin/sh")
            .arg("-c")
            .arg(format!("touch {}/ok.o", scratch_dir.display()))
            .current_dir(&pkg_dir)
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stdout = SandboxStdio::Null;
        cmd.stderr = SandboxStdio::Null;
        let status = sb.spawn(cmd).unwrap().wait().unwrap();
        assert!(
            status.success(),
            "isolated gyp scratch write failed: {status:?}"
        );

        // Non-isolated strict mode must allow rename(2) from ~/.cache into package_dir (no EXDEV).
        use std::os::unix::fs::MetadataExt as _;
        let cache_file = home.join(".cache").join("artifact.bin");
        std::fs::write(&cache_file, b"ok").unwrap();
        let src_meta = std::fs::metadata(&cache_file).unwrap();
        let src_id = (src_meta.dev(), src_meta.ino());
        let sb_strict = match crate::new_for_platform_with_options(
            spec,
            SandboxMode::Enforce,
            SandboxOptions {
                allow_degraded: false,
                deny_outbound_network: true,
                build_cache_isolation: false,
                ..SandboxOptions::default()
            },
        ) {
            Ok(sb) => sb,
            Err(SandboxError::KernelTooOld { .. } | SandboxError::LandlockUnavailable { .. }) => {
                return;
            }
            Err(e) => panic!("strict factory failed: {e:?}"),
        };
        let dst = pkg_dir.join("moved.bin");
        let mut rename_cmd = if std::path::Path::new("/usr/bin/python3").is_file() {
            SandboxedCommand::new("/usr/bin/python3")
                .arg("-c")
                .arg("import os, sys; os.rename(sys.argv[1], sys.argv[2])")
                .arg(&cache_file)
                .arg(&dst)
                .current_dir(&pkg_dir)
                .envs_cleared([("PATH", "/usr/bin:/bin")])
        } else {
            SandboxedCommand::new("/bin/sh")
                .arg("-c")
                .arg(format!("mv {} {}", cache_file.display(), dst.display()))
                .current_dir(&pkg_dir)
                .envs_cleared([("PATH", "/usr/bin:/bin")])
        };
        rename_cmd.stdout = SandboxStdio::Null;
        rename_cmd.stderr = SandboxStdio::Null;
        let rename_status = sb_strict.spawn(rename_cmd).unwrap().wait().unwrap();
        assert!(
            rename_status.success() && dst.is_file(),
            "rename(2) from ~/.cache into package_dir must succeed in strict mode: {rename_status:?}"
        );
        let dst_meta = std::fs::metadata(&dst).unwrap();
        assert_eq!(
            (dst_meta.dev(), dst_meta.ino()),
            src_id,
            "rename(2) must preserve inode rather than falling back to copy+unlink on EXDEV"
        );
    }

    #[test]
    fn approved_unix_socket_resolves_safe_symlink_and_rejects_writable_root_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let outside = root.join("agent-runtime");
        let writable = root.join("writable-cache");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&writable).unwrap();

        let real_socket = outside.join("agent.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&real_socket).unwrap();

        let safe_link = root.join("ssh-auth.sock");
        std::os::unix::fs::symlink(&real_socket, &safe_link).unwrap();
        let resolved =
            resolve_approved_unix_socket_path(&safe_link, std::slice::from_ref(&writable))
                .expect("safe symlinked socket outside writable roots must resolve");
        assert_eq!(resolved, real_socket);

        let unsafe_link = writable.join("poisoned.sock");
        std::os::unix::fs::symlink(&real_socket, &unsafe_link).unwrap();
        let err = resolve_approved_unix_socket_path(&unsafe_link, std::slice::from_ref(&writable))
            .expect_err("symlinked socket under a script-writable root must be refused");
        assert!(
            err.contains("a link lifecycle scripts can change"),
            "unexpected error: {err}"
        );

        let rel_err = resolve_approved_unix_socket_path(std::path::Path::new("rel.sock"), &[])
            .expect_err("relative socket path must be refused");
        assert!(rel_err.contains("absolute"), "unexpected error: {rel_err}");
    }

    #[test]
    fn approved_unix_socket_rejects_multi_hop_symlink_passing_through_writable_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let safe = root.join("safe");
        let outside = root.join("agent-runtime");
        let writable = root.join("writable-cache");
        std::fs::create_dir_all(&safe).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&writable).unwrap();

        let real_socket = outside.join("agent.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&real_socket).unwrap();

        // Multi-hop symlink outside writable root -> symlink inside writable root -> real socket.
        let writable_hop = writable.join("hop.sock");
        std::os::unix::fs::symlink(&real_socket, &writable_hop).unwrap();
        let outer_abs_link = safe.join("agent-abs.sock");
        std::os::unix::fs::symlink(&writable_hop, &outer_abs_link).unwrap();
        let err =
            resolve_approved_unix_socket_path(&outer_abs_link, std::slice::from_ref(&writable))
                .expect_err("multi-hop symlink traversing a writable root must be refused");
        assert!(
            err.contains("a link lifecycle scripts can change"),
            "unexpected error: {err}"
        );

        // Relative multi-hop symlink traversing into writable root.
        let outer_rel_link = safe.join("agent-rel.sock");
        std::os::unix::fs::symlink("../writable-cache/hop.sock", &outer_rel_link).unwrap();
        let rel_err =
            resolve_approved_unix_socket_path(&outer_rel_link, std::slice::from_ref(&writable))
                .expect_err("relative multi-hop symlink into a writable root must be refused");
        assert!(
            rel_err.contains("a link lifecycle scripts can change"),
            "unexpected error: {rel_err}"
        );

        // Multi-hop symlink whose target enters a symlinked directory inside writable root.
        let writable_dir_hop = writable.join("dir-hop");
        std::os::unix::fs::symlink(&outside, &writable_dir_hop).unwrap();
        let outer_dir_link = safe.join("agent-via-dir.sock");
        std::os::unix::fs::symlink(writable_dir_hop.join("agent.sock"), &outer_dir_link).unwrap();
        let dir_err =
            resolve_approved_unix_socket_path(&outer_dir_link, std::slice::from_ref(&writable))
                .expect_err("symlink traversing a writable directory symlink must be refused");
        assert!(
            dir_err.contains("a link lifecycle scripts can change"),
            "unexpected error: {dir_err}"
        );

        // Multi-hop symlink completely outside writable roots still resolves.
        let safe_hop = safe.join("safe-hop.sock");
        std::os::unix::fs::symlink(&real_socket, &safe_hop).unwrap();
        let safe_chain = safe.join("safe-chain.sock");
        std::os::unix::fs::symlink(&safe_hop, &safe_chain).unwrap();
        let resolved =
            resolve_approved_unix_socket_path(&safe_chain, std::slice::from_ref(&writable))
                .expect("safe multi-hop symlink chain must resolve");
        assert_eq!(resolved, real_socket);

        // Symlink loop stops at MAXSYMLINKS.
        let loop_a = safe.join("loop-a.sock");
        let loop_b = safe.join("loop-b.sock");
        std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
        std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();
        assert!(
            resolve_approved_unix_socket_path(&loop_a, std::slice::from_ref(&writable)).is_err(),
            "symlink loop must fail instead of recursing forever"
        );
    }
}
