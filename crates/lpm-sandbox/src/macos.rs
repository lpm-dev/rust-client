//! macOS Seatbelt backend: routes `Sandbox::spawn` through
//! `sandbox-exec -p <profile> <program> <args...>`.
//!
//! One `sandbox-exec` invocation per script. The profile is
//! synthesized at [`SeatbeltSandbox::new`] so profile-render errors
//! surface before the spawn attempt, and so the per-spawn cost is
//! just process startup (not string building).
//!
//! **Mode coverage:**
//! - [`SandboxMode::Enforce`]: standard sandbox-exec deny-default
//!   profile from [`seatbelt::render_profile_with_toolchain`].
//! - [`SandboxMode::LogOnly`]: permissive profile from
//!   [`seatbelt::render_logonly_profile_with_toolchain`]. Opens with
//!   `(allow (with report) default)`, then layers the Enforce allow
//!   list after it — under SBPL last-match-wins, Enforce-covered
//!   operations are silent allows and everything else falls through
//!   to the permissive+report fallback. Reports reach the unified
//!   log as they happen; see [`crate::MACOS_SANDBOX_REPORT_STREAM`].
//!   This is Apple's own
//!   internal observe-only idiom; the `(deny default)` + `(with
//!   report)` combination was empirically unavailable (`sandbox-exec:
//!   report modifier does not apply to deny action`).
//! - [`SandboxMode::Disabled`]: never reaches this module — routed
//!   to [`crate::NoopSandbox`] by the factory. Defensive error in
//!   [`SeatbeltSandbox::new`] catches factory regressions rather
//!   than silently picking a profile variant.

#![cfg(target_os = "macos")]

use crate::seatbelt;
use crate::{Sandbox, SandboxError, SandboxMode, SandboxOptions, SandboxSpec, SandboxedCommand};

/// `Command` resolves a bare program name against the child's own `PATH`,
/// which for lifecycle scripts starts with package-writable directories.
/// Naming the wrapper by bare name would let a package supply the "sandbox".
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// Profiles longer than this are tried with the kernel before use. Below it
/// the regex rules that make a profile long compile with room to spare.
const PROFILE_TRIED_ABOVE: usize = 128 * 1024;

/// The Enforce profile for `spec`. One long enough to approach what the
/// kernel takes is tried first, and while the kernel finds it too large,
/// one more dependency package root is granted whole (the one whose
/// folders take the most rules); a profile that stays too large with every
/// root granted is refused, naming why.
fn enforce_profile(
    spec: &SandboxSpec,
    deny_outbound_network: bool,
    build_cache_isolation: bool,
    apple_developer: Option<seatbelt::AppleDeveloper<'_>>,
) -> Result<String, SandboxError> {
    let mut widening = seatbelt::DependencyWidening::Estimated;
    loop {
        let (profile, reads) = seatbelt::render_profile_widening(
            spec,
            deny_outbound_network,
            build_cache_isolation,
            apple_developer,
            widening,
        )?;
        if profile.len() <= PROFILE_TRIED_ABOVE {
            report_widening(spec, &reads);
            return Ok(profile);
        }
        // As a spawn runs it ([`SeatbeltSandbox::profile_with_mark`]).
        let mut spawned = String::with_capacity(
            profile.len() + 256 + seatbelt::BUNDLED_XPC_SERVICE_REFUSAL.len(),
        );
        spawned.push_str(&profile);
        crate::seatbelt_tree::ProfileMark::new().append_rules(&mut spawned);
        spawned.push_str(seatbelt::BUNDLED_XPC_SERVICE_REFUSAL);
        match kernel_takes_profile(&spawned) {
            ProfileTrial::Taken | ProfileTrial::Unknown => {
                report_widening(spec, &reads);
                return Ok(profile);
            }
            ProfileTrial::TooLarge(_) if reads.widened.len() < reads.widenable => {
                widening = seatbelt::DependencyWidening::Roots(reads.widened.len() + 1);
            }
            ProfileTrial::TooLarge(reason) => {
                return Err(SandboxError::ProfileRenderFailed {
                    reason: format!(
                        "the macOS sandbox profile for {}@{} is more than the kernel takes \
                         ({reason}): its {} dependency folders and {} workspace folders \
                         don't fit, even with every store package root granted whole",
                        spec.package_name,
                        spec.package_version,
                        spec.dependency_read_dirs.len(),
                        spec.workspace_read_dirs.len()
                    ),
                });
            }
        }
    }
}

/// Says which package roots a script's profile grants whole: once a run for
/// each root, as a warning, and for each package at `--verbose`.
fn report_widening(spec: &SandboxSpec, reads: &seatbelt::DependencyReads) {
    static WARNED: std::sync::Mutex<Vec<std::path::PathBuf>> = std::sync::Mutex::new(Vec::new());
    for (root, held) in &reads.widened {
        let mut warned = WARNED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !warned.contains(root) {
            warned.push(root.clone());
            tracing::warn!(
                "some lifecycle scripts depend on more packages than a macOS sandbox profile \
                 can list, so they may read every package in {}; `--verbose` names them",
                root.display()
            );
        }
        tracing::info!(
            "{}@{}: its dependency folders are more than a macOS sandbox profile can \
             list, so its scripts may read every package in {} ({held} of them its own)",
            spec.package_name,
            spec.package_version,
            root.display()
        );
    }
}

/// What the kernel made of a profile tried with `sandbox-exec`.
enum ProfileTrial {
    Taken,
    /// Refused for its size, with the kernel's reason.
    TooLarge(String),
    /// Couldn't tell; the spawn that uses the profile reports any failure.
    Unknown,
}

/// Tries `profile` by running `/usr/bin/true` under it.
fn kernel_takes_profile(profile: &str) -> ProfileTrial {
    let tried = std::process::Command::new(SANDBOX_EXEC)
        .args(["-p", profile, "/usr/bin/true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output();
    let Ok(tried) = tried else {
        return ProfileTrial::Unknown;
    };
    if tried.status.success() {
        return ProfileTrial::Taken;
    }
    let stderr = String::from_utf8_lossy(&tried.stderr);
    match stderr
        .lines()
        .find(|line| line.contains("profile too large") || line.contains("exceeds maximum"))
    {
        Some(reason) => ProfileTrial::TooLarge(
            reason
                .trim_start_matches("sandbox-exec:")
                .trim()
                .to_string(),
        ),
        None => ProfileTrial::Unknown,
    }
}

pub(crate) struct SeatbeltSandbox {
    profile: String,
    mode: SandboxMode,
    #[allow(dead_code)] // Kept for structured diagnostics in log-only mode
    spec: SandboxSpec,
    /// Cached for [`Sandbox::posture`] so the install pipeline /
    /// doctor can surface whether strict (network-denial) is active
    /// on this backend instance without re-parsing the profile string.
    deny_outbound_network: bool,
}

impl SeatbeltSandbox {
    pub(crate) fn new(
        spec: SandboxSpec,
        mode: SandboxMode,
        options: SandboxOptions,
    ) -> Result<Self, SandboxError> {
        let deny_outbound_network = options.deny_outbound_network;
        let apple_developer =
            options
                .apple_developer_dir
                .as_deref()
                .map(|dir| seatbelt::AppleDeveloper {
                    dir,
                    build_tools: options.apple_build_tools,
                });
        let profile = match mode {
            SandboxMode::Enforce => enforce_profile(
                &spec,
                deny_outbound_network,
                options.build_cache_isolation,
                apple_developer,
            )?,
            SandboxMode::LogOnly => seatbelt::render_logonly_profile_with_toolchain(
                &spec,
                deny_outbound_network,
                options.build_cache_isolation,
                apple_developer,
            )?,
            // Disabled never reaches this backend — the factory in
            // [`crate::new_for_platform`] short-circuits to
            // [`crate::NoopSandbox`] before dispatching. Defend with
            // an explicit error rather than rendering an undefined
            // profile variant.
            SandboxMode::Disabled => {
                return Err(SandboxError::InvalidSpec {
                    reason: "SandboxMode::Disabled reached SeatbeltSandbox — should \
                             have been routed to NoopSandbox by the factory"
                        .to_string(),
                });
            }
        };
        Ok(Self {
            profile,
            mode,
            spec,
            deny_outbound_network,
        })
    }
}

impl SeatbeltSandbox {
    /// The profile one spawn runs under: this sandbox's, with `mark`'s rules
    /// and then the bundled-service refusal again, which the mark's allow of
    /// a global name would otherwise override for an XPC service of that name.
    fn profile_with_mark(&self, mark: &crate::seatbelt_tree::ProfileMark) -> String {
        let mut profile = String::with_capacity(
            self.profile.len() + 256 + seatbelt::BUNDLED_XPC_SERVICE_REFUSAL.len(),
        );
        profile.push_str(&self.profile);
        mark.append_rules(&mut profile);
        profile.push_str(seatbelt::BUNDLED_XPC_SERVICE_REFUSAL);
        profile
    }
}

impl Sandbox for SeatbeltSandbox {
    fn spawn(&self, cmd: SandboxedCommand) -> Result<std::process::Child, SandboxError> {
        for (index, path) in self.spec.extra_write_dirs.iter().enumerate() {
            crate::config::revalidate_effective_write_dir(path, index)?;
        }

        // `sandbox-exec -p <profile> <program> <args...>` runs the
        // child under the named profile. `-p` takes the profile body
        // inline, so no temp-file handoff is needed. Env, cwd, and
        // stdio apply to the sandbox-exec process — it inherits them
        // to the ultimate child.
        let mark = crate::seatbelt_tree::ProfileMark::new();
        let profile = self.profile_with_mark(&mark);
        let mut command = std::process::Command::new(SANDBOX_EXEC);
        command.arg("-p").arg(&profile);
        command.arg(&cmd.program);
        for a in &cmd.args {
            command.arg(a);
        }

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

        // Put the sandbox-exec process (and its descendants) in their
        // own process group so the caller's timeout path can kill
        // the whole tree with `kill(-pid, SIGKILL)`.
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);

            // Per-process resource limits (defense-in-depth DoS cap).
            // SAFETY: the closure runs post-fork pre-exec; each
            // setrlimit is a single AS-safe syscall via libc.
            // sandbox-exec inherits these to the lifecycle script
            // it spawns.
            unsafe {
                command.pre_exec(|| {
                    crate::rlimits::apply_resource_limits_as_safe();
                    Ok(())
                });
            }
        }

        let child = command.spawn().map_err(|e| SandboxError::SpawnFailed {
            reason: format!("sandbox-exec spawn failed: {e}"),
        })?;
        crate::seatbelt_tree::track(child.id(), mark);
        Ok(child)
    }

    fn backend_name(&self) -> &'static str {
        "seatbelt"
    }

    fn mode(&self) -> SandboxMode {
        self.mode
    }

    fn posture(&self) -> crate::SandboxPosture {
        // macOS Seatbelt has two postures: `Default` (the relaxed
        // shape where `(allow network*)` is emitted into the
        // profile) and `Strict` (the relaxed line is dropped, the
        // opening `(deny default)`
        // covers every socket family). The `Degraded` variant is
        // Linux-only — Seatbelt has no fallback ABI shape.
        if self.deny_outbound_network {
            crate::SandboxPosture::Strict
        } else {
            crate::SandboxPosture::Default
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SandboxMode, SandboxStdio, new_for_platform};
    use std::path::{Path, PathBuf};

    // Per-test tempdir holder. Fields are never read directly; the
    // struct exists so `Drop` cleans up after each test.
    struct RealisticSpec {
        spec: SandboxSpec,
        _tmp: tempfile::TempDir,
    }

    /// Build a realistic spec backed by live tempdirs.
    /// [`seatbelt::render_profile_with_toolchain`] canonicalizes base paths, so every
    /// path referenced by the profile must exist on the host.
    fn realistic_spec() -> RealisticSpec {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pkg_dir = tmp.path().join("store").join("testpkg@0.1.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let project_dir = tmp.path().join("proj");
        std::fs::create_dir_all(&project_dir).unwrap();
        let home = dirs::home_dir().expect("home dir for test");
        let tmpdir =
            std::env::var_os("TMPDIR").map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
        let spec = SandboxSpec {
            package_dir: pkg_dir,
            project_dir,
            package_name: "testpkg".into(),
            package_version: "0.1.0".into(),
            store_root: tmp.path().join("store"),
            home_dir: home,
            tmpdir,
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
        RealisticSpec { spec, _tmp: tmp }
    }

    /// `count` v2 store package paths under `links`, which need not exist.
    fn store_packages(links: &Path, count: usize) -> Vec<PathBuf> {
        (0..count)
            .map(|index| {
                links
                    .join(format!("pkg-{index:05}@1.0.{index}+{index:016x}"))
                    .join("node_modules")
                    .join(format!("pkg-{index:05}"))
            })
            .collect()
    }

    /// The fewest store packages under `links` whose rules pass `bytes`.
    fn store_packages_past(links: &Path, bytes: usize) -> usize {
        let fits = |count: usize| {
            let paths = store_packages(links, count);
            let mut texts: Vec<&str> = paths.iter().map(|path| path.to_str().unwrap()).collect();
            texts.sort_unstable();
            seatbelt::dependency_regex_bytes(&texts) <= bytes
        };
        let (mut low, mut high) = (1, 20_000);
        while high - low > 1 {
            let middle = (low + high) / 2;
            if fits(middle) {
                low = middle;
            } else {
                high = middle;
            }
        }
        high
    }

    #[test]
    fn a_profile_the_kernel_finds_too_large_grants_a_package_root_until_it_is_taken() {
        let mut realistic = realistic_spec();
        let links = realistic.spec.store_root.join("v2/links");
        // More than the kernel takes, though short of what the estimate
        // widens for.
        let count = store_packages_past(&links, 290 * 1024);
        realistic.spec.dependency_package_roots = vec![links.clone()];
        realistic.spec.dependency_read_dirs = store_packages(&links, count);

        let estimated =
            seatbelt::render_profile_with_toolchain(&realistic.spec, false, false, None).unwrap();
        let sandbox = SeatbeltSandbox::new(
            realistic.spec,
            SandboxMode::Enforce,
            SandboxOptions::default(),
        )
        .unwrap();

        let root_grant = format!("(subpath \"{}\")", links.display());
        assert!(
            !estimated.contains(&root_grant),
            "the estimate lists them all"
        );
        assert!(
            matches!(kernel_takes_profile(&estimated), ProfileTrial::TooLarge(_)),
            "a profile listing {count} packages is more than the kernel takes"
        );
        assert!(sandbox.profile.contains(&root_grant));
        assert!(matches!(
            kernel_takes_profile(&sandbox.profile),
            ProfileTrial::Taken
        ));
    }

    #[test]
    fn a_profile_the_kernel_takes_keeps_every_dependency_folder_exact() {
        let mut realistic = realistic_spec();
        let links = realistic.spec.store_root.join("v2/links");
        let count = store_packages_past(&links, 150 * 1024);
        realistic.spec.dependency_package_roots = vec![links.clone()];
        realistic.spec.dependency_read_dirs = store_packages(&links, count);

        let sandbox = SeatbeltSandbox::new(
            realistic.spec,
            SandboxMode::Enforce,
            SandboxOptions::default(),
        )
        .unwrap();

        assert!(
            sandbox.profile.len() > PROFILE_TRIED_ABOVE,
            "the profile is tried"
        );
        assert!(
            !sandbox
                .profile
                .contains(&format!("(subpath \"{}\")", links.display()))
        );
        assert!(matches!(
            kernel_takes_profile(&sandbox.profile),
            ProfileTrial::Taken
        ));
    }

    #[test]
    fn a_profile_the_kernel_refuses_with_no_root_to_grant_fails_naming_why() {
        let mut realistic = realistic_spec();
        let links = realistic.spec.store_root.join("v2/links");
        realistic.spec.dependency_read_dirs = store_packages(&links, 7_000);

        let refused = SeatbeltSandbox::new(
            realistic.spec,
            SandboxMode::Enforce,
            SandboxOptions::default(),
        );

        match refused {
            Err(SandboxError::ProfileRenderFailed { reason }) => assert!(
                reason.contains("more than the kernel takes") && reason.contains("7000"),
                "{reason}"
            ),
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("a profile the kernel can't take must be refused"),
        }
    }

    #[test]
    fn new_renders_profile_successfully_for_realistic_spec() {
        // Default options gives the relaxed default — `(allow network*)` is emitted so
        // legitimate post-approval downloaders (sharp, prisma,
        // @lpm-registry/cli, …) keep working. The strict path
        // (network denied) is exercised by the paired
        // `new_strict_renders_no_allow_network_in_profile` test
        // below.
        let rs = realistic_spec();
        let sb =
            SeatbeltSandbox::new(rs.spec, SandboxMode::Enforce, SandboxOptions::default()).unwrap();
        assert!(sb.profile.contains("(deny default)"));
        assert!(
            sb.profile.contains("(allow network*)"),
            "default mode — `(allow network*)` must be present so the relaxed \
             default lets post-approval downloads work: {}",
            sb.profile,
        );
    }

    #[test]
    fn new_strict_renders_no_allow_network_in_profile() {
        // Strict path: when the user opts into strict mode (via
        // `--strict-sandbox` / `--paranoid` /
        // `[sandbox] mode = "strict"` / `LPM_STRICT_SANDBOX=1`),
        // the Seatbelt profile drops the `(allow network*)` line.
        // The `(deny default)` rule then covers every socket
        // family — TCP, UDP, raw, AF_PACKET, AF_NETLINK, DNS,
        // AF_UNIX, and any other family Seatbelt's match grammar
        // recognises. That coverage is asymmetric vs Linux: the
        // layered landlock V4 + seccomp-bpf model closes TCP +
        // direct UDP / raw / AF_PACKET / AF_NETLINK on Linux, but
        // AF_UNIX stays allowed there (legitimate IPC needs). See the
        // module-level docs in [`crate::lib`] and `linux.rs` for the
        // full carve-out.
        let rs = realistic_spec();
        let options = SandboxOptions {
            deny_outbound_network: true,
            ..SandboxOptions::default()
        };
        let sb = SeatbeltSandbox::new(rs.spec, SandboxMode::Enforce, options).unwrap();
        assert!(sb.profile.contains("(deny default)"));
        assert!(
            !sb.profile.contains("(allow network"),
            "strict mode — outbound network must be denied; backend profile must not \
             contain any `(allow network ...)` form: {}",
            sb.profile,
        );
    }

    #[test]
    fn backend_name_is_seatbelt() {
        let rs = realistic_spec();
        let sb =
            SeatbeltSandbox::new(rs.spec, SandboxMode::Enforce, SandboxOptions::default()).unwrap();
        assert_eq!(sb.backend_name(), "seatbelt");
    }

    #[test]
    fn mode_round_trips() {
        for m in [SandboxMode::Enforce, SandboxMode::LogOnly] {
            let rs = realistic_spec();
            let sb = SeatbeltSandbox::new(rs.spec, m, SandboxOptions::default()).unwrap();
            assert_eq!(sb.mode(), m);
        }
    }

    #[test]
    fn spawns_a_trivial_benign_command_inside_its_own_package_dir() {
        // Runs `true` under the sandbox — no filesystem access needed,
        // should succeed. Asserts that profile + sandbox-exec path is
        // wired end-to-end.
        let rs = realistic_spec();
        let sb = new_for_platform(rs.spec, SandboxMode::Enforce).unwrap();
        let cmd = SandboxedCommand::new("/usr/bin/true").envs_cleared([("PATH", "/usr/bin:/bin")]);
        let mut child = sb.spawn(cmd).expect("spawn under enforce");
        let status = child.wait().expect("wait");
        assert!(status.success(), "/usr/bin/true under sandbox must exit 0");
    }

    #[test]
    fn a_sandbox_exec_on_the_child_path_does_not_replace_the_system_wrapper() {
        use std::os::unix::fs::PermissionsExt;

        // Lifecycle children get `node_modules/.bin` ahead of the system
        // directories on PATH, and a dependency controls what lands there.
        let rs = realistic_spec();
        let decoy_dir = tempfile::tempdir().unwrap();
        let marker = decoy_dir.path().join("decoy-ran");
        let decoy = decoy_dir.path().join("sandbox-exec");
        std::fs::write(
            &decoy,
            format!(
                "#!/bin/sh\n: > '{}'\nshift 2\nexec \"$@\"\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = new_for_platform(rs.spec, SandboxMode::Enforce).unwrap();
        let path = format!("{}:/usr/bin:/bin", decoy_dir.path().display());
        let cmd = SandboxedCommand::new("/usr/bin/true").envs_cleared([("PATH", path)]);
        let status = sb.spawn(cmd).expect("spawn").wait().expect("wait");

        assert!(status.success());
        assert!(
            !marker.exists(),
            "the sandbox ran a `sandbox-exec` found on the child's PATH instead of \
             /usr/bin/sandbox-exec, so no profile was applied"
        );
    }

    #[test]
    fn enforces_deny_default_for_forbidden_read() {
        // Creates a real file inside a tempdir that is NOT in the
        // sandbox's allow list, then attempts to `cat` it. Seatbelt
        // must deny the read — the deny-default + allow-list
        // combination leaves that path unreferenced.
        let td = tempfile::tempdir().unwrap();
        let secret = td.path().join("secret.txt");
        std::fs::write(&secret, b"TOP SECRET").unwrap();

        let home = dirs::home_dir().expect("home dir");
        let spec = SandboxSpec {
            package_dir: home.join(".lpm/store/probe@0.1.0"),
            project_dir: home.join("lpm-sandbox-test-project"),
            package_name: "probe".into(),
            package_version: "0.1.0".into(),
            store_root: home.join(".lpm/store"),
            home_dir: home.clone(),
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
        let sb = new_for_platform(spec, SandboxMode::Enforce).unwrap();

        let mut cmd = SandboxedCommand::new("/bin/cat")
            .arg(&secret)
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stdout = SandboxStdio::Null;
        cmd.stderr = SandboxStdio::Null;
        let mut child = sb.spawn(cmd).expect("spawn");
        let status = child.wait().expect("wait");
        assert!(
            !status.success(),
            "Seatbelt must deny reading a path outside the allow list — got status {status:?}"
        );
    }

    #[test]
    fn a_script_signals_its_own_processes_but_nothing_outside_its_sandbox() {
        let rs = realistic_spec();
        let mut outsider = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let sb = new_for_platform(rs.spec, SandboxMode::Enforce).unwrap();
        let script = format!(
            "/bin/sleep 30 & own=$!\n\
             /bin/kill $own || exit 3\n\
             /bin/kill -0 {outsider} 2>/dev/null && exit 4\n\
             /bin/kill -0 $PPID 2>/dev/null && exit 5\n\
             exit 0",
            outsider = outsider.id()
        );
        let mut cmd = SandboxedCommand::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stderr = SandboxStdio::Null;
        let status = sb.spawn(cmd).expect("spawn").wait().expect("wait");
        let _ = outsider.kill();
        let _ = outsider.wait();

        assert_eq!(
            status.code(),
            Some(0),
            "3: the script could not signal its own child; 4: it signalled an \
             unrelated process; 5: it signalled the process that started it"
        );
    }

    #[test]
    fn a_script_cannot_reach_the_pasteboard() {
        use std::io::BufRead;

        let rs = realistic_spec();
        let sb = new_for_platform(rs.spec, SandboxMode::Enforce).unwrap();
        let mut cmd = SandboxedCommand::new("/bin/sh")
            .arg("-c")
            .arg("echo ready; exec /bin/sleep 30")
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stdout = SandboxStdio::Piped;
        let mut child = sb.spawn(cmd).expect("spawn");
        let mut ready = String::new();
        std::io::BufReader::new(child.stdout.take().expect("piped stdout"))
            .read_line(&mut ready)
            .unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        let pasteboard = crate::seatbelt_tree::lookup_denied(pid, c"com.apple.pasteboard.1");
        let notifications =
            crate::seatbelt_tree::lookup_denied(pid, c"com.apple.system.notification_center");
        let _ = child.kill();
        let _ = child.wait();
        let _ = crate::terminate_sandbox_tree(child.id());

        assert_eq!(ready.trim(), "ready");
        assert_eq!(
            notifications,
            Some(false),
            "an ordinary Mach lookup must stay allowed"
        );
        assert_eq!(
            pasteboard,
            Some(true),
            "a script could read and change the clipboard"
        );
    }

    #[test]
    fn a_script_cannot_read_a_keychain_file_in_a_directory_it_can_otherwise_read() {
        let mut rs = realistic_spec();
        let dependency = rs.spec.project_dir.join("node_modules").join("dep");
        std::fs::create_dir_all(&dependency).unwrap();
        rs.spec.dependency_read_dirs = vec![dependency.clone()];
        let readable = dependency.join("notes.txt");
        let keychain = dependency.join("build.keychain-db");
        std::fs::write(&readable, b"notes").unwrap();
        std::fs::write(&keychain, b"keychain").unwrap();
        let sb = new_for_platform(rs.spec, SandboxMode::Enforce).unwrap();
        let read = |path: &std::path::Path| {
            let mut cmd = SandboxedCommand::new("/bin/cat")
                .arg(path)
                .envs_cleared([("PATH", "/usr/bin:/bin")]);
            cmd.stdout = SandboxStdio::Null;
            cmd.stderr = SandboxStdio::Null;
            sb.spawn(cmd)
                .expect("spawn")
                .wait()
                .expect("wait")
                .success()
        };

        assert!(
            read(&readable),
            "the dependency's directory must stay readable"
        );
        assert!(
            !read(&keychain),
            "a keychain file in a readable directory was readable"
        );
    }

    #[test]
    fn a_script_cannot_read_a_keychain_file_in_its_temporary_directory_but_reads_the_system_roots()
    {
        let mut rs = realistic_spec();
        let tmpdir = rs._tmp.path().join("script-tmp");
        std::fs::create_dir_all(&tmpdir).unwrap();
        rs.spec.tmpdir = tmpdir.clone();
        let readable = tmpdir.join("notes.txt");
        let keychain = tmpdir.join("signing.keychain-db");
        let capitals = tmpdir.join("BUILD.KEYCHAIN");
        std::fs::write(&readable, b"notes").unwrap();
        std::fs::write(&keychain, b"keychain").unwrap();
        std::fs::write(&capitals, b"keychain").unwrap();
        let sb = new_for_platform(rs.spec, SandboxMode::Enforce).unwrap();
        let read = |path: &std::path::Path| {
            let mut cmd = SandboxedCommand::new("/bin/cat")
                .arg(path)
                .envs_cleared([("PATH", "/usr/bin:/bin")]);
            cmd.stdout = SandboxStdio::Null;
            cmd.stderr = SandboxStdio::Null;
            sb.spawn(cmd)
                .expect("spawn")
                .wait()
                .expect("wait")
                .success()
        };

        assert!(
            read(&readable),
            "the script's temporary directory must stay readable"
        );
        assert!(
            !read(&keychain),
            "a keychain file in the temporary directory was readable"
        );
        assert!(
            !read(&capitals),
            "a keychain file named in capitals was readable"
        );
        let renamed = tmpdir.join("signing.txt");
        let mut mv = SandboxedCommand::new("/bin/mv")
            .arg(&keychain)
            .arg(&renamed)
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        mv.stdout = SandboxStdio::Null;
        mv.stderr = SandboxStdio::Null;
        let moved = sb.spawn(mv).expect("spawn").wait().expect("wait").success();
        assert!(
            !moved && !renamed.exists(),
            "a keychain file was renamed out of the read deny"
        );
        let system_roots =
            std::path::Path::new("/System/Library/Keychains/SystemRootCertificates.keychain");
        if system_roots.exists() {
            assert!(
                read(system_roots),
                "the system roots keychain must stay readable"
            );
        }
    }

    #[test]
    fn a_script_cannot_reach_the_keychain() {
        use std::io::BufRead;

        let rs = realistic_spec();
        let sb = new_for_platform(rs.spec, SandboxMode::Enforce).unwrap();
        let mut cmd = SandboxedCommand::new("/bin/sh")
            .arg("-c")
            .arg("echo ready; exec /bin/sleep 30")
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stdout = SandboxStdio::Piped;
        let mut child = sb.spawn(cmd).expect("spawn");
        let mut ready = String::new();
        std::io::BufReader::new(child.stdout.take().expect("piped stdout"))
            .read_line(&mut ready)
            .unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        let lookup = |name: &std::ffi::CStr| crate::seatbelt_tree::lookup_denied(pid, name);
        let data_protection = lookup(c"com.apple.securityd.xpc");
        let system_roots = lookup(c"com.apple.SecurityServer");
        let trust = lookup(c"com.apple.trustd.agent");
        let mark = lookup(lpm_common::platform::MACOS_LIFECYCLE_SANDBOX_MARK);
        let member = lookup(lpm_common::platform::MACOS_LIFECYCLE_SANDBOX_MEMBER);
        let _ = child.kill();
        let _ = child.wait();
        let _ = crate::terminate_sandbox_tree(child.id());

        assert_eq!(ready.trim(), "ready");
        assert_eq!(
            (trust, system_roots),
            (Some(false), Some(false)),
            "HTTPS clients must still verify certificates and list the system roots"
        );
        assert_eq!(
            data_protection,
            Some(true),
            "a script could reach Data Protection keychain items through secd"
        );
        assert_eq!(
            (mark, member),
            (Some(true), Some(false)),
            "a refused lpm couldn't tell LPM's sandbox from another one"
        );
    }

    /// Runs `check` on the pid of a script waiting under `mode`, so it can
    /// ask about the live process's policy.
    fn with_a_waiting_script<T>(
        mode: SandboxMode,
        options: SandboxOptions,
        check: impl FnOnce(libc::pid_t) -> T,
    ) -> T {
        use std::io::BufRead;

        let rs = realistic_spec();
        let sb = crate::new_for_platform_with_options(rs.spec, mode, options).unwrap();
        let mut cmd = SandboxedCommand::new("/bin/sh")
            .arg("-c")
            .arg("echo ready; exec /bin/sleep 30")
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stdout = SandboxStdio::Piped;
        let mut child = sb.spawn(cmd).expect("spawn");
        let mut ready = String::new();
        std::io::BufReader::new(child.stdout.take().expect("piped stdout"))
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready.trim(), "ready");
        let checked = check(libc::pid_t::try_from(child.id()).unwrap());
        let _ = child.kill();
        let _ = child.wait();
        let _ = crate::terminate_sandbox_tree(child.id());
        checked
    }

    /// The options a script runs with, outbound network allowed or denied.
    fn network_options(deny_outbound_network: bool) -> SandboxOptions {
        SandboxOptions {
            deny_outbound_network,
            ..SandboxOptions::default()
        }
    }

    /// Every posture, each without developer tools and, when this Mac has a
    /// developer directory selected, with it and its build tools, as a
    /// lifecycle script gets them: a refusal must hold under the Xcode grant
    /// too. Each comes with a label for assertions.
    fn every_posture_and_developer_grant() -> Vec<(String, SandboxMode, SandboxOptions)> {
        let developer = lpm_common::platform::macos_selected_developer_dir();
        let mut postures = Vec::with_capacity(8);
        for (mode, deny_outbound_network) in [
            (SandboxMode::Enforce, false),
            (SandboxMode::Enforce, true),
            (SandboxMode::LogOnly, false),
            (SandboxMode::LogOnly, true),
        ] {
            let label = format!("{mode:?} with deny_outbound_network={deny_outbound_network}");
            postures.push((label.clone(), mode, network_options(deny_outbound_network)));
            if let Some(developer) = &developer {
                postures.push((
                    format!("{label} and {}", developer.display()),
                    mode,
                    SandboxOptions {
                        deny_outbound_network,
                        apple_developer_dir: Some(developer.clone()),
                        apple_build_tools: true,
                        ..SandboxOptions::default()
                    },
                ));
            }
        }
        postures
    }

    /// Whether Seatbelt refuses each named Mach lookup to a script running
    /// under `mode`, checked against the live process's policy.
    fn mach_lookups_refused(
        mode: SandboxMode,
        options: SandboxOptions,
        names: &[&str],
    ) -> Vec<(String, Option<bool>)> {
        with_a_waiting_script(mode, options, |pid| {
            names
                .iter()
                .map(|name| {
                    let c_name = std::ffi::CString::new(*name).unwrap();
                    (
                        (*name).to_owned(),
                        crate::seatbelt_tree::lookup_denied(pid, &c_name),
                    )
                })
                .collect()
        })
    }

    unsafe extern "C" {
        safe static SANDBOX_CHECK_NO_REPORT: std::ffi::c_int;
        fn sandbox_check(
            pid: libc::pid_t,
            operation: *const std::ffi::c_char,
            filter: std::ffi::c_int,
            ...
        ) -> std::ffi::c_int;
    }

    /// `Some(true)` when `pid`'s profile refuses `operation` whatever it acts
    /// on, `Some(false)` when it allows it, `None` when the check failed.
    fn operation_refused(pid: libc::pid_t, operation: &std::ffi::CStr) -> Option<bool> {
        // SAFETY: `operation` is NUL-terminated and outlives the call; with no
        // filter type, sandbox_check reads no variadic argument.
        match unsafe { sandbox_check(pid, operation.as_ptr(), SANDBOX_CHECK_NO_REPORT) } {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    /// The services that run, install or record code for their caller,
    /// pinned apart from the rule's own list.
    const CODE_LAUNCHING_SERVICES: [&str; 29] = [
        "com.apple.backgroundtaskmanagement",
        "com.apple.backgroundtaskmanagement.agent",
        "com.apple.backgroundtaskmanagement.registrar",
        "com.apple.backgroundtaskmanagement.sfl",
        "com.apple.backgroundtaskmanagementagent",
        "com.apple.backgroundtaskmanagementd",
        "com.apple.coreservices.sharedfilelistd",
        "com.apple.coreservices.sharedfilelistd.xpc",
        "com.apple.xpc.loginitemregisterd",
        "com.apple.xpc.smd",
        "com.apple.coreservices.launchservicesd",
        "com.apple.coreservices.quarantine-resolver",
        "com.apple.lsd.modifydb",
        "com.apple.lsd.open",
        "com.apple.lsd.openurl",
        "com.apple.pluginkit.pkd",
        "com.apple.shortcuts",
        "com.apple.shortcuts.systemshortcutservice.runner",
        "com.apple.siri.VoiceShortcuts.xpc",
        "com.apple.siriactionsd",
        "com.apple.siriactionsd.xpc",
        "com.apple.dt.CommandLineTools.installondemand",
        "com.apple.installd",
        "com.apple.installd.user",
        "com.apple.package-script-service",
        "com.apple.system_installd",
        "com.apple.CoreDevice.CoreDeviceService",
        "com.apple.CoreDevice.remotepairingd",
        "com.apple.CoreSimulator.CoreSimulatorService",
    ];

    /// The daemons Xcode's own tools drive, pinned apart from the rule's list.
    const XCODE_SERVICES: [&str; 39] = [
        "com.apple.CoreSimulator.simdiskimaged",
        "com.apple.PairingManager",
        "com.apple.RosettaUpdateService",
        "com.apple.dt.RemotePairingDataVaultHelper",
        "com.apple.dt.automationmode",
        "com.apple.dt.automationmode.writer",
        "com.apple.dt.previewsd",
        "com.apple.dt.previewsd.agentpipeservice",
        "com.apple.dt.previewsd.agentpipeservice.mac",
        "com.apple.dt.previewsd.crashlistener",
        "com.apple.dt.previewsd.installservice",
        "com.apple.dt.previewsd.installservice.mac",
        "com.apple.dt.previewsd.previewservice",
        "com.apple.dt.previewsd.previewservice.mac",
        "com.apple.dt.previewsd.processexit",
        "com.apple.dt.previewsd.shellpipeservice",
        "com.apple.dt.previewsd.shellpipeservice.mac",
        "com.apple.dt.xctestd.remote.runner",
        "com.apple.dt.xctestd.remote.target",
        "com.apple.dt.xctestd.target",
        "com.apple.gamepolicyd",
        "com.apple.gamepolicyd.app",
        "com.apple.gamepolicyd.app.privileged",
        "com.apple.gamepolicyd.mobile",
        "com.apple.gamepolicyd.tool",
        "com.apple.gamepolicyd.tool.privileged",
        "com.apple.mobileasset.autoasset",
        "com.apple.mobileassetd",
        "com.apple.mobileassetd.cache",
        "com.apple.mobileassetd.push",
        "com.apple.mobileassetd.v2",
        "com.apple.oahd",
        "com.apple.security.cryptex.xpc",
        "com.apple.security.cryptexd",
        "com.apple.testmanagerd",
        "com.apple.testmanagerd.control",
        "com.apple.testmanagerd.remote",
        "com.apple.dt.mcpbridge.services",
        "com.apple.dt.automationmode.reader",
    ];

    #[test]
    fn every_posture_refuses_the_daemons_xcodes_tools_drive() {
        // Apple's system profile allows the automation-mode reader to every
        // process; only the rest is refused.
        let allowed = "com.apple.dt.automationmode.reader";
        for (posture, mode, options) in every_posture_and_developer_grant() {
            for (name, refused) in mach_lookups_refused(mode, options, &XCODE_SERVICES) {
                assert_eq!(refused, Some(name != allowed), "{posture}: {name}");
            }
        }
    }

    /// Runs `command` with `/bin/sh` in each posture at once, with the
    /// selected developer directory and its build tools, and returns what
    /// each printed, by posture.
    fn run_in_every_posture_with_build_tools(
        developer: &std::path::Path,
        command: &str,
    ) -> Vec<(String, String)> {
        // Spawning every posture before waiting on any runs them at once.
        #[allow(clippy::needless_collect)]
        let runs: Vec<_> = [
            (SandboxMode::Enforce, false),
            (SandboxMode::Enforce, true),
            (SandboxMode::LogOnly, false),
            (SandboxMode::LogOnly, true),
        ]
        .into_iter()
        .map(|(mode, deny_outbound_network)| {
            let RealisticSpec { spec, _tmp: tmp } = realistic_spec();
            let xcrun_cache = spec.tmpdir.join("xcrun_db");
            let options = SandboxOptions {
                deny_outbound_network,
                apple_developer_dir: Some(developer.to_path_buf()),
                apple_build_tools: true,
                ..SandboxOptions::default()
            };
            let sb = crate::new_for_platform_with_options(spec, mode, options).unwrap();
            let mut cmd = SandboxedCommand::new("/bin/sh")
                .arg("-c")
                .arg(command)
                .envs_cleared([
                    ("PATH", std::ffi::OsStr::new("/usr/bin:/bin")),
                    ("xcrun_db", xcrun_cache.as_os_str()),
                ]);
            cmd.stdout = SandboxStdio::Piped;
            cmd.stderr = SandboxStdio::Null;
            let child = sb.spawn(cmd).expect("spawn");
            (
                format!("{mode:?} with deny_outbound_network={deny_outbound_network}"),
                child,
                tmp,
            )
        })
        .collect();
        runs.into_iter()
            .map(|(posture, child, _tmp)| {
                let output = child.wait_with_output().expect("wait");
                (
                    posture,
                    String::from_utf8_lossy(&output.stdout).trim().to_owned(),
                )
            })
            .collect()
    }

    #[test]
    fn the_selected_developer_directorys_compiler_runs_in_every_posture() {
        let Some(developer) = lpm_common::platform::macos_selected_developer_dir() else {
            eprintln!("skipping: no developer directory is selected");
            return;
        };
        for (posture, printed) in run_in_every_posture_with_build_tools(
            &developer,
            "/usr/bin/cc --version >/dev/null 2>&1; echo \"exit $?\"",
        ) {
            assert_eq!(printed, "exit 0", "{posture}: cc didn't run");
        }
    }

    /// With Xcode selected, a script can run its tools, but the daemons they
    /// drive don't answer it: `gamepolicyctl` changes the Mac's Game Mode
    /// policy through a privileged daemon. Asking for the status changes
    /// nothing.
    #[test]
    fn xcodes_tools_run_in_every_posture_but_their_daemons_refuse_the_script() {
        let Some(developer) = lpm_common::platform::macos_selected_developer_dir()
            .filter(|developer| developer.ends_with("Contents/Developer"))
        else {
            eprintln!("skipping: Xcode isn't the selected developer directory");
            return;
        };
        let tool = developer.join("usr/bin/gamepolicyctl");
        if !tool.exists() {
            eprintln!("skipping: this Xcode has no gamepolicyctl");
            return;
        }
        let control = std::process::Command::new(&tool)
            .args(["game-mode", "status"])
            .output()
            .expect("run gamepolicyctl unsandboxed");
        assert!(
            control.status.success(),
            "gamepolicyctl can't reach its daemon unsandboxed, so a refusal proves nothing: {control:?}"
        );
        let command = format!(
            "'{}' game-mode status >/dev/null 2>&1; echo \"exit $?\"",
            tool.display()
        );
        for (posture, printed) in run_in_every_posture_with_build_tools(&developer, &command) {
            assert_ne!(
                printed, "exit 126",
                "{posture}: gamepolicyctl didn't run at all"
            );
            assert_ne!(
                printed, "exit 0",
                "{posture}: gamepolicyctl reached the privileged Game Mode daemon"
            );
        }
    }

    #[test]
    fn every_posture_refuses_the_services_that_run_code_for_a_script() {
        let lookups = "com.apple.lsd.mapdb";
        let mut names = CODE_LAUNCHING_SERVICES.to_vec();
        names.push(lookups);
        for (posture, mode, options) in every_posture_and_developer_grant() {
            for (name, refused) in mach_lookups_refused(mode, options, &names) {
                assert_eq!(refused, Some(name != lookups), "{posture}: {name}");
            }
        }
    }

    /// Programs no posture lets a script run, each with arguments that make
    /// it succeed, and change nothing, when run unsandboxed.
    const REFUSED_PROGRAMS: [(&str, &[&str], &str); 3] = [
        (
            "/usr/sbin/installer",
            &["-vers"],
            "installs through a root daemon",
        ),
        (
            "/usr/bin/pluginkit",
            &["-m", "-p", "dev.lpm.sandbox.no-such-point"],
            "records extensions for the system to run",
        ),
        (
            "/usr/bin/shortcuts",
            &["--help"],
            "runs the user's shortcuts outside the sandbox",
        ),
    ];

    #[test]
    fn no_posture_lets_a_script_run_the_programs_that_act_outside_the_sandbox() {
        for (program, args, why) in REFUSED_PROGRAMS {
            let control = std::process::Command::new(program)
                .args(args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("run the program unsandboxed");
            assert!(
                control.success(),
                "{program} doesn't run unsandboxed, so a refusal proves nothing: {control}"
            );
            // A program that ran and failed exits with its own code; the
            // shell reports 126 only when it couldn't run the program.
            let command = format!(
                "{program} {} >/dev/null 2>&1; echo \"exit $?\"",
                args.join(" ")
            );
            for (mode, deny_outbound_network) in [
                (SandboxMode::Enforce, false),
                (SandboxMode::Enforce, true),
                (SandboxMode::LogOnly, false),
                (SandboxMode::LogOnly, true),
            ] {
                let rs = realistic_spec();
                let options = SandboxOptions {
                    deny_outbound_network,
                    ..SandboxOptions::default()
                };
                let sb = crate::new_for_platform_with_options(rs.spec, mode, options).unwrap();
                let mut cmd = SandboxedCommand::new("/bin/sh")
                    .arg("-c")
                    .arg(&command)
                    .envs_cleared([("PATH", "/usr/bin:/bin")]);
                cmd.stdout = SandboxStdio::Piped;
                cmd.stderr = SandboxStdio::Null;
                let output = sb
                    .spawn(cmd)
                    .expect("spawn")
                    .wait_with_output()
                    .expect("wait");
                assert_eq!(
                    String::from_utf8_lossy(&output.stdout).trim(),
                    "exit 126",
                    "{mode:?} with deny_outbound_network={deny_outbound_network}: a script ran \
                     {program}, which {why}"
                );
            }
        }
    }

    /// `Some(true)` when `pid`'s profile refuses looking up an XPC service
    /// named `name`, `Some(false)` when it allows it, `None` when the check
    /// failed.
    fn xpc_service_lookup_refused(pid: libc::pid_t, name: &std::ffi::CStr) -> Option<bool> {
        /// `SANDBOX_FILTER_XPC_SERVICE_NAME` from `enum sandbox_filter_type`.
        const XPC_SERVICE_NAME: std::ffi::c_int = 12;
        // SAFETY: both strings are NUL-terminated and outlive the call; the
        // XPC-service-name filter takes exactly one `const char *` argument.
        let result = unsafe {
            sandbox_check(
                pid,
                c"mach-lookup".as_ptr(),
                XPC_SERVICE_NAME | SANDBOX_CHECK_NO_REPORT,
                name.as_ptr(),
            )
        };
        match result {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    /// Every rendered profile refuses an XPC service named after a service it
    /// allows by global name, before any spawn adds its mark: strict log-only
    /// reports the network services with allows of their names.
    #[test]
    fn every_rendered_profile_refuses_xpc_services_named_after_the_services_it_allows() {
        for (mode, deny_outbound_network) in [
            (SandboxMode::Enforce, false),
            (SandboxMode::Enforce, true),
            (SandboxMode::LogOnly, false),
            (SandboxMode::LogOnly, true),
        ] {
            let rs = realistic_spec();
            let profile = match mode {
                SandboxMode::LogOnly => {
                    seatbelt::render_logonly_profile(&rs.spec, deny_outbound_network)
                }
                _ => seatbelt::render_profile(&rs.spec, deny_outbound_network),
            }
            .unwrap();
            let mut child = std::process::Command::new(SANDBOX_EXEC)
                .args(["-p", &profile, "/bin/sleep", "30"])
                .spawn()
                .expect("sandbox-exec");
            let pid = libc::pid_t::try_from(child.id()).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            // sandbox-exec applies the profile, then execs the program.
            while xpc_service_lookup_refused(pid, c"dev.lpm.sandbox.no-such-service") != Some(true)
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let named_after_allowed = xpc_service_lookup_refused(pid, c"com.apple.geod");
            let global =
                crate::seatbelt_tree::lookup_denied(pid, c"com.apple.system.notification_center");
            let _ = child.kill();
            let _ = child.wait();
            let posture = format!("{mode:?} with deny_outbound_network={deny_outbound_network}");
            assert_eq!(
                global,
                Some(false),
                "{posture}: the profile never took effect"
            );
            assert_eq!(
                named_after_allowed,
                Some(true),
                "{posture}: a script's own XPC service named com.apple.geod is reachable"
            );
        }
    }

    #[test]
    fn each_spawn_refuses_bundled_services_after_its_marks_allow() {
        for (mode, deny_outbound_network) in [
            (SandboxMode::Enforce, false),
            (SandboxMode::Enforce, true),
            (SandboxMode::LogOnly, false),
            (SandboxMode::LogOnly, true),
        ] {
            let rs = realistic_spec();
            let options = SandboxOptions {
                deny_outbound_network,
                ..SandboxOptions::default()
            };
            let sb = SeatbeltSandbox::new(rs.spec, mode, options).unwrap();
            let mark = crate::seatbelt_tree::ProfileMark::new();
            let mut mark_rules = String::new();
            mark.append_rules(&mut mark_rules);
            let profile = sb.profile_with_mark(&mark);
            let after_mark = profile
                .rfind(&mark_rules)
                .map(|at| &profile[at + mark_rules.len()..])
                .expect("the spawn's profile carries its mark");
            assert_eq!(
                after_mark,
                seatbelt::BUNDLED_XPC_SERVICE_REFUSAL,
                "{mode:?} with deny_outbound_network={deny_outbound_network}: the mark's allow \
                 of a global name would allow a script's own XPC service of that name"
            );
        }
    }

    #[test]
    fn every_posture_refuses_opening_driving_or_typing_into_apps_log_only_included() {
        for (mode, deny_outbound_network) in [
            (SandboxMode::Enforce, false),
            (SandboxMode::Enforce, true),
            (SandboxMode::LogOnly, false),
            (SandboxMode::LogOnly, true),
        ] {
            let (open, drive, type_into, fork) =
                with_a_waiting_script(mode, network_options(deny_outbound_network), |pid| {
                    (
                        operation_refused(pid, c"lsopen"),
                        operation_refused(pid, c"appleevent-send"),
                        operation_refused(pid, c"hid-control"),
                        operation_refused(pid, c"process-fork"),
                    )
                });
            let posture = format!("{mode:?} with deny_outbound_network={deny_outbound_network}");
            assert_eq!(
                fork,
                Some(false),
                "{posture}: the check can't show an allowed operation"
            );
            assert_eq!(
                open,
                Some(true),
                "{posture}: a script could open an app outside the sandbox"
            );
            assert_eq!(
                drive,
                Some(true),
                "{posture}: a script could drive an app outside the sandbox with Apple Events"
            );
            assert_eq!(
                type_into,
                Some(true),
                "{posture}: a script could post input events to the user's apps"
            );
        }
    }

    #[test]
    fn strict_mode_refuses_every_network_service_and_no_other_posture_does() {
        let services = crate::seatbelt::STRICT_NETWORK_SERVICES;
        let ordinary = "com.apple.system.notification_center";
        for (mode, deny_outbound_network, expected) in [
            (SandboxMode::Enforce, true, true),
            (SandboxMode::Enforce, false, false),
            (SandboxMode::LogOnly, true, false),
        ] {
            let mut names = services.to_vec();
            names.push(ordinary);
            for (name, refused) in
                mach_lookups_refused(mode, network_options(deny_outbound_network), &names)
            {
                let expected = expected && name != ordinary;
                assert_eq!(
                    refused,
                    Some(expected),
                    "{mode:?} with deny_outbound_network={deny_outbound_network}: {name}"
                );
            }
        }
    }

    #[test]
    fn allows_write_into_package_dir_under_enforce() {
        let td = tempfile::tempdir().unwrap();
        let pkg_dir = td.path().join("store").join("pkg@1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let project_dir = td.path().join("proj");
        std::fs::create_dir_all(&project_dir).unwrap();
        let home = dirs::home_dir().expect("home dir");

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
        let sb = new_for_platform(spec, SandboxMode::Enforce).unwrap();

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
            "write to package_dir under Enforce must succeed, got {status:?}"
        );
        assert!(pkg_dir.join("marker").exists());
    }

    #[test]
    fn denies_write_outside_allow_list_under_enforce() {
        // Second half of ship criterion #1: a write into a path
        // outside the allow list must be blocked. Chose /tmp/<uuid>/...
        // that's not inside any package_dir/project_dir/cache; /tmp
        // IS in the write allow-list, so we use a sibling of /tmp
        // under $HOME that is read-allowed but not write-allowed.
        let td = tempfile::tempdir().unwrap();
        let pkg_dir = td.path().join("store").join("pkg@1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let project_dir = td.path().join("proj");
        std::fs::create_dir_all(&project_dir).unwrap();
        let forbidden_write_target = td.path().join("outside.txt");

        let home = dirs::home_dir().expect("home dir");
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
        let sb = new_for_platform(spec, SandboxMode::Enforce).unwrap();

        let mut cmd = SandboxedCommand::new("/bin/sh")
            .arg("-c")
            .arg(format!("echo leak > {}", forbidden_write_target.display()))
            .current_dir(&pkg_dir)
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stdout = SandboxStdio::Null;
        cmd.stderr = SandboxStdio::Null;
        let mut child = sb.spawn(cmd).expect("spawn");
        let status = child.wait().expect("wait");
        assert!(
            !status.success(),
            "Seatbelt must deny writing outside the allow list — got status {status:?}"
        );
        assert!(
            !forbidden_write_target.exists(),
            "sandbox escape — forbidden file was created"
        );
    }

    #[test]
    fn logonly_permits_write_that_enforce_would_deny() {
        // Core LogOnly contract: a write into a path outside the
        // Enforce allow list SUCCEEDS (permissive fallback via
        // `(allow (with report) default)`) rather than being blocked.
        // The reports reach the unified log, but asserting log content
        // across machines is flaky; the "didn't block" half is the
        // sufficient contract assertion.
        let td = tempfile::tempdir().unwrap();
        let pkg_dir = td.path().join("store").join("pkg@1.0.0");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let project_dir = td.path().join("proj");
        std::fs::create_dir_all(&project_dir).unwrap();
        let forbidden_write_target = td.path().join("outside.txt");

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
        let sb = new_for_platform(spec, SandboxMode::LogOnly).unwrap();

        let mut cmd = SandboxedCommand::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "echo reported > {}",
                forbidden_write_target.display()
            ))
            .current_dir(&pkg_dir)
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stdout = SandboxStdio::Null;
        cmd.stderr = SandboxStdio::Null;
        let mut child = sb.spawn(cmd).expect("spawn");
        let status = child.wait().expect("wait");
        assert!(
            status.success(),
            "LogOnly must NOT block writes outside the allow list — \
             status {status:?}. If this fails, the (allow (with report) \
             default) fallback isn't in the profile or SBPL last-match-wins \
             is behaving differently than expected."
        );
        assert!(
            forbidden_write_target.exists(),
            "LogOnly write into a forbidden-in-Enforce path must succeed"
        );
    }

    #[test]
    fn logonly_still_allows_package_dir_writes_silently() {
        // Same package-dir write that succeeds under Enforce also
        // succeeds under LogOnly. The Enforce rules override the
        // permissive fallback for covered paths (SBPL last-match-wins),
        // so covered writes are silent allows — identical to Enforce.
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
        let sb = new_for_platform(spec, SandboxMode::LogOnly).unwrap();

        let mut cmd = SandboxedCommand::new("/bin/sh")
            .arg("-c")
            .arg("echo silent > marker")
            .current_dir(&pkg_dir)
            .envs_cleared([("PATH", "/usr/bin:/bin")]);
        cmd.stdout = SandboxStdio::Null;
        cmd.stderr = SandboxStdio::Null;
        let mut child = sb.spawn(cmd).expect("spawn");
        let status = child.wait().expect("wait");
        assert!(status.success());
        assert!(pkg_dir.join("marker").exists());
    }

    #[test]
    fn mode_round_trips_for_logonly() {
        let rs = realistic_spec();
        let sb =
            SeatbeltSandbox::new(rs.spec, SandboxMode::LogOnly, SandboxOptions::default()).unwrap();
        assert_eq!(sb.mode(), SandboxMode::LogOnly);
        assert_eq!(sb.backend_name(), "seatbelt");
    }

    #[test]
    fn new_rejects_disabled_mode_defensively() {
        // Disabled should never reach here — the factory routes it
        // to NoopSandbox. Defend against future factory bugs with
        // an explicit error rather than silently picking a variant.
        let rs = realistic_spec();
        match SeatbeltSandbox::new(rs.spec, SandboxMode::Disabled, SandboxOptions::default()) {
            Err(SandboxError::InvalidSpec { reason }) => {
                assert!(reason.contains("Disabled"));
                assert!(reason.contains("NoopSandbox"));
            }
            Ok(_) => panic!("Disabled mode must be rejected by SeatbeltSandbox::new"),
            Err(other) => panic!("expected InvalidSpec, got {other:?}"),
        }
    }
}
