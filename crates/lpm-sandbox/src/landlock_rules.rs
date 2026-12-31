//! Path+access rule description for the Linux landlock backend.
//!
//! Deliberately platform-neutral so it can be unit-tested on macOS
//! host (the CI Linux target exercises the real landlock install).
//! The landlock-specific bits — ABI negotiation, `PathFd` open, rule
//! install, `restrict_self` — live in [`crate::linux`].
//!
//! Rule layout:
//! - Project reads follow approved capabilities; toolchain and system reads stay available.
//! - Writes narrow (package store dir + the package's own layout dir in
//!   `.lpm` + `node_modules/.prisma` for a hoisted `@prisma/client` + known
//!   caches + temp + extras from `sandboxWriteDirs`).
//! - No blanket home-dir read — `~/.ssh`, `~/.aws`, `~/.config/**`
//!   outside `~/.cache`/`~/.node-gyp`/`~/.npm` stay denied by default.
//!
//! Landlock semantics: rules are **additive** (union of access bits).
//! A read/write rule also grants reads, so writable roots require the same
//! capability authorization as explicit project reads.

use crate::SandboxSpec;
use std::path::PathBuf;

/// Access level a landlock rule grants for a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleAccess {
    /// Read-only: `ReadFile` + `ReadDir` (in landlock terms). Covers
    /// open-for-read, stat, readdir, and readlink on symlinks under
    /// the path.
    Read,
    /// Full filesystem write access (read + create + remove + write), with
    /// `AccessFs::ResolveUnix` masked off on Landlock ABI V9+ so scripts
    /// cannot connect to host Unix sockets outside the sandbox domain while
    /// preserving identical rights across caches and package dirs for `rename(2)`.
    /// Sockets created inside the sandbox remain reachable without `ResolveUnix`.
    ReadWrite,
    /// Listing only: `ReadDir`, for a directory whose entries are granted
    /// one by one. Landlock applies it to every directory below, which
    /// shows names, never contents.
    List,
    /// Pathname Unix-socket connection only (`AccessFs::ResolveUnix` on ABI V9+),
    /// granted for approved `passEnv` sockets in default mode.
    ResolveUnix,
}

impl RuleAccess {
    /// Whether this rule grants any write capability on its target path.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn is_writable(self) -> bool {
        match self {
            Self::ReadWrite => true,
            Self::Read | Self::List | Self::ResolveUnix => false,
        }
    }
}

/// Read-only system paths every reasonable Linux lifecycle script
/// needs. Listed in a const so the rules-layer contract is visible
/// from one place. The escape corpus asserts these stay narrow
/// (e.g. no `/root`, no `/`).
pub(crate) const SYSTEM_READ_PATHS: &[&str] = &[
    // Binaries, libraries, and the dynamic linker. On usr-merged
    // distros `/bin` and `/sbin` are symlinks to `/usr/bin` and
    // `/usr/sbin`, but landlock follows them so rules stay correct.
    "/usr", "/bin", "/sbin", "/lib", "/lib64",
    // Locale, resolver, `ld.so.conf`, `ld.so.cache`, timezone,
    // ca-certificates — the "system configuration" reads libc and
    // network scripts expect.
    //
    // Accepted-posture (M56): the `/etc` grant exposes
    // world-readable host configuration that a malicious lifecycle
    // script can copy into allowed outputs / logs / tar caches —
    // `/etc/machine-id`, `/etc/resolv.conf`, `/etc/hosts`, proxy /
    // VPN / MDM markers under `/etc/sysctl.d/*`, and (when
    // permissions allow) parts of Docker / Kubernetes / corporate
    // tooling. Narrowing this would break the resolver + dynamic
    // linker on every Linux distribution; the trade-off is that
    // network containment + project-output containment must remain
    // the primary defence against exfiltration of these reads.
    "/etc",
    // Runtime probes need procfs. Landlock additionally restricts ptrace-style
    // reads of processes outside the sandbox's domain, including peer environ.
    "/proc",
    // `/dev/null`, `/dev/urandom`, `/dev/tty`, `/dev/fd/*`,
    // `/dev/std{in,out,err}`. Narrower than the Seatbelt profile
    // because landlock doesn't expose iokit-style device classes;
    // containment on raw block devices is enforced at the unix
    // permission layer instead, which is adequate for the script
    // runner's threat model.
    "/dev",
];

/// Describe the full rule set for a given [`SandboxSpec`]. Order is
/// deterministic — tests pin on it indirectly (e.g. "first read rule
/// is package_dir") for regression catches.
///
/// Returns `Vec<(PathBuf, RuleAccess)>` instead of real
/// `landlock::PathBeneath` values so the function is:
/// 1. Testable without a Linux kernel (runs on macOS host).
/// 2. Free of unsafe `PathFd` opens at rule-description time (those
///    happen in the child's pre_exec hook in [`crate::linux`]).
#[cfg(test)]
pub(crate) fn describe_rules(spec: &SandboxSpec) -> Vec<(PathBuf, RuleAccess)> {
    describe_rules_with_isolation(spec, false)
}

/// The rules for the spec's workspace folders: the paths of each the
/// script may read (see [`crate::workspace_reads`]), so Landlock, which
/// can't subtract from a grant, never grants a withheld file, and listing
/// for the directories granted entry by entry. Landlock's listing reaches
/// every directory below its rule's, so a directory with a withheld
/// directory anywhere below it can't be listed: that would show the names
/// inside, such as those under `.git` or in a project the script doesn't
/// read.
pub(crate) fn workspace_read_rules(spec: &SandboxSpec) -> Vec<(PathBuf, RuleAccess)> {
    let reads = crate::workspace_reads::workspace_reads(spec);
    let listable = reads
        .split_dirs
        .into_iter()
        .filter(|split| !split.holds_withheld_dir)
        .map(|split| (split.path, RuleAccess::List));
    reads
        .readable
        .into_iter()
        .map(|path| (path, RuleAccess::Read))
        .chain(listable)
        .collect()
}

pub(crate) fn describe_rules_with_isolation(
    spec: &SandboxSpec,
    build_cache_isolation: bool,
) -> Vec<(PathBuf, RuleAccess)> {
    let mut rules = Vec::with_capacity(32 + spec.extra_write_dirs.len());

    // Read-only system baseline.
    for p in SYSTEM_READ_PATHS {
        rules.push((PathBuf::from(p), RuleAccess::Read));
    }

    // Under build-cache isolation a script reads only its package and the
    // dependency directories its caller names. Otherwise it may also read
    // the project's dependencies and metadata. The live package directory
    // receives its own rule below because virtual-store package bytes can
    // resolve outside the project through symlinks.
    if !build_cache_isolation {
        rules.extend(
            crate::project_reads::allowed_project_reads(spec)
                .into_iter()
                .map(|path| (path, RuleAccess::Read)),
        );
    }
    rules.extend(
        spec.dependency_read_dirs
            .iter()
            .chain(&spec.source_read_dirs)
            .cloned()
            .map(|path| (path, RuleAccess::Read)),
    );
    // NVM and Volta toolchains. Missing paths are filtered at FD-open time.
    let nvm = spec.home_dir.join(".nvm").join("versions");
    rules.push((nvm, RuleAccess::Read));
    for rel in [
        [".volta", "bin"].as_slice(),
        [".volta", "tools", "user"].as_slice(),
        [".volta", "tools", "image"].as_slice(),
        [".volta", "tools", "inventory"].as_slice(),
        [".volta", "hooks.json"].as_slice(),
    ] {
        let mut path = spec.home_dir.clone();
        for part in rel {
            path.push(part);
        }
        rules.push((path, RuleAccess::Read));
    }

    // Read+write — the narrow write list.
    //
    // Accepted-posture notes (L30, M64):
    //
    // - **`package_dir`** is RW because postinstall scripts that
    //   build native artifacts (esbuild, sharp, sqlite-prebuilt)
    //   legitimately write into their own package directory. The
    //   side-effect is that an approved script can rewrite its own
    //   `package.json` between installs to launder the next
    //   `script_hash` — but the trusted-bindings layer detects that
    //   as `BindingDrift` and re-prompts.
    //
    // - **`~/.cache`, `~/.node-gyp`, `~/.npm`** are RW because
    //   npm-driven tooling chains (node-gyp prebuilt-headers,
    //   puppeteer/playwright Chromium downloads, npm-shaped install
    //   caches) depend on them. The side-effect is that an
    //   approved script can poison user-wide cache state for
    //   future installs of the same package via other tools. Tightening
    //   would require either a per-tool allowlist or migrating those
    //   tools to LPM-controlled cache directories.
    rules.push((spec.package_dir.clone(), RuleAccess::ReadWrite));
    for gyp_dir in crate::gyp_target_write_dirs(spec) {
        rules.push((gyp_dir, RuleAccess::ReadWrite));
    }
    if build_cache_isolation {
        rules.push((spec.home_dir.join(".node-gyp"), RuleAccess::Read));
        rules.push((
            spec.home_dir.join(".cache").join("node-gyp"),
            RuleAccess::Read,
        ));
    } else {
        if let Some(path) = crate::hoisted_prisma_client_dir(
            &spec.project_dir,
            &spec.package_dir,
            &spec.package_name,
        ) {
            rules.push((path, RuleAccess::ReadWrite));
        }
        if let Some(path) = crate::package_layout_write_dir(&spec.project_dir, &spec.package_dir) {
            rules.push((path, RuleAccess::ReadWrite));
        }
        rules.push((spec.home_dir.join(".cache"), RuleAccess::ReadWrite));
        rules.push((spec.home_dir.join(".node-gyp"), RuleAccess::ReadWrite));
        rules.push((spec.home_dir.join(".npm"), RuleAccess::ReadWrite));
    }
    rules.push((spec.tmpdir.clone(), RuleAccess::ReadWrite));
    // `/dev/null` and `/dev/tty` as writable — shells redirect to
    // them constantly. The broader `/dev` Read rule already covers
    // reading these; the ReadWrite rule adds write bits. Union
    // semantics means the net effect is ReadWrite on the two
    // literals and Read on everything else under `/dev`.
    rules.push((PathBuf::from("/dev/null"), RuleAccess::ReadWrite));
    rules.push((PathBuf::from("/dev/tty"), RuleAccess::ReadWrite));

    if !build_cache_isolation {
        for sock in &spec.unix_socket_connect_allow {
            rules.push((sock.clone(), RuleAccess::ResolveUnix));
        }

        // Per-project extras from `package.json > lpm > scripts >
        // sandboxWriteDirs`. Loader guarantees absolute paths.
        for p in &spec.extra_write_dirs {
            rules.push((p.clone(), RuleAccess::ReadWrite));
        }
    }

    rules
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn spec() -> SandboxSpec {
        SandboxSpec {
            package_dir: PathBuf::from("/lpm-store/prisma@5.22.0"),
            project_dir: PathBuf::from("/home/u/proj"),
            package_name: "prisma".into(),
            package_version: "5.22.0".into(),
            store_root: PathBuf::from("/lpm-store"),
            home_dir: PathBuf::from("/home/u"),
            tmpdir: PathBuf::from("/tmp/lpm-scratch"),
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

    fn contains_rule(rules: &[(PathBuf, RuleAccess)], path: &str, access: RuleAccess) -> bool {
        rules
            .iter()
            .any(|(p, a)| p.as_os_str() == path && *a == access)
    }

    #[test]
    fn a_workspace_folder_is_read_by_its_entries_without_its_secret_files() {
        let temp = tempfile::tempdir().unwrap();
        let member = temp.path();
        std::fs::write(member.join("index.js"), "module.exports = 1;").unwrap();
        std::fs::write(member.join(".env"), "SECRET=1").unwrap();
        let mut spec = spec();
        spec.workspace_read_dirs = vec![crate::WorkspaceReadDir {
            dir: member.to_path_buf(),
            excluded: Vec::new(),
            names_checked_below: member.to_path_buf(),
        }];

        let rules = workspace_read_rules(&spec);

        let member = member.canonicalize().unwrap();
        assert_eq!(
            rules,
            vec![
                (member.join("index.js"), RuleAccess::Read),
                (member, RuleAccess::List),
            ]
        );
    }

    /// Landlock's `ReadDir` reaches every directory below the rule's, so a
    /// list rule above a withheld directory would show the names in it.
    #[test]
    fn only_a_split_directory_without_a_withheld_directory_below_it_is_listable() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        for file in [
            "index.js",
            ".git/refs/heads/main",
            "src/lib.js",
            "src/.env",
            "packages/billing/index.js",
            "packages/app/index.js",
        ] {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }
        let mut spec = spec();
        spec.workspace_read_dirs = vec![crate::WorkspaceReadDir {
            dir: root.clone(),
            names_checked_below: root.clone(),
            excluded: vec![root.join("packages/billing")],
        }];

        let rules = workspace_read_rules(&spec);

        let listed: Vec<_> = rules
            .iter()
            .filter(|(_, access)| *access == RuleAccess::List)
            .map(|(path, _)| path.clone())
            .collect();
        assert_eq!(listed, vec![root.join("src")], "{rules:?}");
        assert!(contains_rule(
            &rules,
            root.join("packages/app").to_str().unwrap(),
            RuleAccess::Read
        ));
    }

    /// Every installed member has LPM's state, and many a build cache:
    /// withheld, but nothing that needs hiding from a listing, so the
    /// member can still be listed. A `.git` below can't be.
    #[test]
    fn a_folder_holding_only_project_state_and_caches_below_is_listable() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        for file in [
            "member/index.js",
            "member/.env",
            "member/.lpm/install-state.json",
            "member/.turbo/log",
            "member/target/out.js",
            "repo/index.js",
            "repo/.git/refs/heads/main",
        ] {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }
        let folder = |dir: &str| crate::WorkspaceReadDir {
            dir: root.join(dir),
            names_checked_below: root.join(dir),
            excluded: Vec::new(),
        };
        let mut spec = spec();
        spec.workspace_read_dirs = vec![folder("member"), folder("repo")];

        let rules = workspace_read_rules(&spec);

        let listed: Vec<_> = rules
            .iter()
            .filter(|(_, access)| *access == RuleAccess::List)
            .map(|(path, _)| path.clone())
            .collect();
        assert_eq!(listed, vec![root.join("member")], "{rules:?}");
    }

    #[test]
    fn package_dir_is_readwrite() {
        let rules = describe_rules(&spec());
        assert!(
            contains_rule(&rules, "/lpm-store/prisma@5.22.0", RuleAccess::ReadWrite),
            "package_dir must be RW so postinstall can write build artifacts: {rules:?}"
        );
    }

    #[test]
    fn a_package_outside_the_project_cannot_write_the_project_node_modules() {
        for package_dir in [
            "/lpm-store/prisma@5.22.0",
            "/home/u/proj/.lpm/wrappers/client@1.0.0/node_modules/client",
        ] {
            let mut outside = spec();
            outside.package_dir = PathBuf::from(package_dir);
            let rules = describe_rules(&outside);
            assert!(
                !contains_rule(&rules, "/home/u/proj/node_modules", RuleAccess::ReadWrite),
                "{package_dir} could rewrite the project's bin shims and package links: {rules:?}"
            );
        }
    }

    #[test]
    fn a_hoisted_prisma_client_writes_only_its_generated_client_beside_it() {
        let mut prisma = spec();
        prisma.package_name = "@prisma/client".into();
        prisma.package_dir = PathBuf::from("/home/u/proj/node_modules/@prisma/client");
        let rules = describe_rules(&prisma);

        assert!(contains_rule(
            &rules,
            "/home/u/proj/node_modules/.prisma",
            RuleAccess::ReadWrite
        ));
        assert!(
            !contains_rule(&rules, "/home/u/proj/node_modules", RuleAccess::ReadWrite),
            "a hoisted package could rewrite bin shims and other packages: {rules:?}"
        );
    }

    #[test]
    fn other_hoisted_packages_write_nothing_in_the_project_node_modules() {
        for (name, package_dir) in [
            ("esbuild", "/home/u/proj/node_modules/esbuild"),
            ("@scope/tool", "/home/u/proj/node_modules/@scope/tool"),
            (
                "@prisma/client",
                "/home/u/proj/node_modules/app/node_modules/@prisma/client",
            ),
        ] {
            let mut hoisted = spec();
            hoisted.package_name = name.into();
            hoisted.package_dir = PathBuf::from(package_dir);
            let rules = describe_rules(&hoisted);
            assert!(
                !rules.iter().any(|(path, access)| {
                    *access == RuleAccess::ReadWrite
                        && path.starts_with("/home/u/proj/node_modules")
                        && path != std::path::Path::new(package_dir)
                }),
                "{package_dir} may write beside itself in node_modules: {rules:?}"
            );
        }
    }

    #[test]
    fn dependency_scripts_cannot_write_the_project_git_hooks() {
        let rules = describe_rules(&spec());
        assert!(
            !rules
                .iter()
                .any(|(path, _)| path.starts_with("/home/u/proj/.husky")),
            "{rules:?}"
        );
    }

    #[test]
    fn narrow_project_reads_preserve_writable_dependency_subpaths() {
        let rules = describe_rules(&spec());
        assert!(!contains_rule(&rules, "/home/u/proj", RuleAccess::Read));
        for packages in [
            "/home/u/proj/.lpm/wrappers",
            "/home/u/proj/.lpm/hoisted/nested",
        ] {
            assert!(contains_rule(&rules, packages, RuleAccess::Read));
            assert!(!contains_rule(&rules, packages, RuleAccess::ReadWrite));
        }
        assert!(
            !rules
                .iter()
                .any(|(path, _)| path == std::path::Path::new("/home/u/proj/.lpm")),
            "LPM's own project state must stay out of reach"
        );
    }

    #[test]
    fn a_package_in_project_state_writes_only_its_own_layout_directory() {
        let mut nested = spec();
        nested.package_dir = PathBuf::from("/home/u/proj/.lpm/hoisted/nested/@scope/client");
        let rules = describe_rules(&nested);

        assert!(contains_rule(
            &rules,
            "/home/u/proj/.lpm/hoisted/nested/@scope/client",
            RuleAccess::ReadWrite
        ));
        assert!(!contains_rule(
            &rules,
            "/home/u/proj/.lpm/hoisted/nested",
            RuleAccess::ReadWrite
        ));
    }

    #[test]
    fn home_cache_paths_are_writable_but_home_itself_is_not() {
        let rules = describe_rules(&spec());
        assert!(contains_rule(
            &rules,
            "/home/u/.cache",
            RuleAccess::ReadWrite
        ));
        assert!(contains_rule(
            &rules,
            "/home/u/.node-gyp",
            RuleAccess::ReadWrite
        ));
        assert!(contains_rule(&rules, "/home/u/.npm", RuleAccess::ReadWrite));
        // No blanket $HOME rule — that would leak ~/.ssh, ~/.aws,
        // ~/.config/git etc.
        assert!(
            !rules.iter().any(|(p, _)| p.as_os_str() == "/home/u"),
            "home_dir itself must not appear in the rule set: {rules:?}"
        );
    }

    #[test]
    fn nvm_versions_is_read_only() {
        let rules = describe_rules(&spec());
        assert!(contains_rule(
            &rules,
            "/home/u/.nvm/versions",
            RuleAccess::Read
        ));
    }

    #[test]
    fn temp_paths_are_writable() {
        let rules = describe_rules(&spec());
        assert!(contains_rule(
            &rules,
            "/tmp/lpm-scratch",
            RuleAccess::ReadWrite
        ));
        assert!(!contains_rule(&rules, "/tmp", RuleAccess::ReadWrite));
    }

    #[test]
    fn approved_unix_sockets_get_resolve_unix_rules_without_write_access() {
        let mut s = spec();
        s.unix_socket_connect_allow = vec![PathBuf::from("/tmp/ssh-agent/agent.sock")];
        let rules = describe_rules(&s);
        assert!(contains_rule(
            &rules,
            "/tmp/ssh-agent/agent.sock",
            RuleAccess::ResolveUnix
        ));
        assert!(!contains_rule(
            &rules,
            "/tmp/ssh-agent/agent.sock",
            RuleAccess::ReadWrite
        ));
        assert!(!RuleAccess::ResolveUnix.is_writable());
        assert!(RuleAccess::ReadWrite.is_writable());
    }

    #[test]
    fn dev_null_and_dev_tty_are_writable_but_other_dev_is_read_only() {
        let rules = describe_rules(&spec());
        assert!(contains_rule(&rules, "/dev", RuleAccess::Read));
        assert!(contains_rule(&rules, "/dev/null", RuleAccess::ReadWrite));
        assert!(contains_rule(&rules, "/dev/tty", RuleAccess::ReadWrite));
        // No blanket /dev RW — additive semantics give us the right
        // union without it.
        assert!(
            !contains_rule(&rules, "/dev", RuleAccess::ReadWrite),
            "/dev must be Read-only; /dev/null + /dev/tty are the narrow RW exceptions"
        );
    }

    #[test]
    fn system_toolchain_paths_are_read_only() {
        let rules = describe_rules(&spec());
        for p in SYSTEM_READ_PATHS {
            assert!(
                contains_rule(&rules, p, RuleAccess::Read),
                "{p} must be readable"
            );
            // Never ReadWrite — system paths must never be writable
            // from a sandboxed script.
            assert!(
                !contains_rule(&rules, p, RuleAccess::ReadWrite),
                "{p} must NEVER be writable from the sandbox"
            );
        }
    }

    #[test]
    fn no_rule_covers_ssh_aws_or_root_home() {
        let rules = describe_rules(&spec());
        for (p, _) in &rules {
            let s = p.to_string_lossy();
            assert!(
                !s.contains("/.ssh"),
                "ssh must never be in the rule set: {s}"
            );
            assert!(
                !s.contains("/.aws"),
                "aws must never be in the rule set: {s}"
            );
            assert!(
                !s.starts_with("/root"),
                "root home must never be in the rule set: {s}"
            );
            // `/home/u` exactly (not the subpaths) was already
            // asserted-absent above; re-check here symmetric with
            // the ssh/aws guard.
            assert_ne!(p.as_os_str(), "/home/u");
        }
    }

    #[test]
    fn extra_write_dirs_are_readwrite_and_preserve_order() {
        let mut s = spec();
        s.extra_write_dirs = vec![
            PathBuf::from("/home/u/proj/build-output"),
            PathBuf::from("/home/u/.cache/ms-playwright"),
        ];
        let rules = describe_rules(&s);
        assert!(contains_rule(
            &rules,
            "/home/u/proj/build-output",
            RuleAccess::ReadWrite
        ));
        assert!(contains_rule(
            &rules,
            "/home/u/.cache/ms-playwright",
            RuleAccess::ReadWrite
        ));
        // The extras are appended at the end of the rule list so
        // trailing-order-dependent layers can rely on the invariant.
        let last = rules.last().unwrap();
        assert_eq!(last.0.as_os_str(), "/home/u/.cache/ms-playwright");
    }

    #[test]
    fn a_source_folder_is_readable_with_and_without_build_cache_isolation() {
        let mut s = spec();
        s.source_read_dirs = vec![PathBuf::from("/home/u/ws/packages/shared")];
        for isolation in [false, true] {
            let rules = describe_rules_with_isolation(&s, isolation);
            assert!(
                contains_rule(&rules, "/home/u/ws/packages/shared", RuleAccess::Read),
                "isolation {isolation}: {rules:?}"
            );
        }
    }

    #[test]
    fn build_cache_isolation_keeps_persistent_writes_package_local() {
        let s = spec();
        let rules = describe_rules_with_isolation(&s, true);

        assert!(contains_rule(
            &rules,
            "/lpm-store/prisma@5.22.0",
            RuleAccess::ReadWrite
        ));
        assert!(!contains_rule(&rules, "/tmp", RuleAccess::ReadWrite));
        assert!(!contains_rule(
            &rules,
            "/home/u/proj/node_modules",
            RuleAccess::ReadWrite
        ));
        assert!(!contains_rule(
            &rules,
            "/home/u/.node-gyp",
            RuleAccess::ReadWrite
        ));
    }

    #[test]
    fn build_cache_isolation_omits_approved_unix_socket_resolve_rules() {
        let mut s = spec();
        s.unix_socket_connect_allow = vec![PathBuf::from("/run/user/1000/ssh-agent.sock")];

        let default_rules = describe_rules_with_isolation(&s, false);
        assert!(contains_rule(
            &default_rules,
            "/run/user/1000/ssh-agent.sock",
            RuleAccess::ResolveUnix,
        ));

        let isolated_rules = describe_rules_with_isolation(&s, true);
        assert!(!contains_rule(
            &isolated_rules,
            "/run/user/1000/ssh-agent.sock",
            RuleAccess::ResolveUnix,
        ));
    }

    #[test]
    fn private_temporary_directory_does_not_grant_all_system_temp() {
        let mut s = spec();
        s.tmpdir = PathBuf::from("/var/tmp/user-xyz");
        let rules = describe_rules(&s);
        assert!(contains_rule(
            &rules,
            "/var/tmp/user-xyz",
            RuleAccess::ReadWrite
        ));
        assert!(!contains_rule(&rules, "/tmp", RuleAccess::ReadWrite));
    }

    #[test]
    fn build_cache_isolation_grants_cached_node_gyp_headers_without_entire_home_cache() {
        let s = spec();
        let rules = describe_rules_with_isolation(&s, true);
        assert!(contains_rule(&rules, "/home/u/.node-gyp", RuleAccess::Read));
        assert!(contains_rule(
            &rules,
            "/home/u/.cache/node-gyp",
            RuleAccess::Read
        ));
        assert!(!contains_rule(&rules, "/home/u/.cache", RuleAccess::Read));
        assert!(!contains_rule(
            &rules,
            "/home/u/.cache",
            RuleAccess::ReadWrite
        ));
    }

    #[test]
    fn landlock_grants_volta_runtime_read_roots_without_home_directory() {
        let s = spec();
        for isolation in [false, true] {
            let rules = describe_rules_with_isolation(&s, isolation);
            for path in [
                "/home/u/.volta/bin",
                "/home/u/.volta/tools/user",
                "/home/u/.volta/tools/image",
                "/home/u/.volta/tools/inventory",
            ] {
                assert!(
                    contains_rule(&rules, path, RuleAccess::Read),
                    "isolation={isolation} missing {path}"
                );
            }
            assert!(!contains_rule(&rules, "/home/u", RuleAccess::Read));
            assert!(!contains_rule(
                &rules,
                "/home/u/.volta",
                RuleAccess::ReadWrite
            ));
        }
    }
}
