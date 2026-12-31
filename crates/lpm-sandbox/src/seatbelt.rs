//! Seatbelt profile synthesis for the macOS `sandbox-exec` backend.
//!
//! Project reads follow approved capabilities; writes stay narrow (package store
//! dir + the package's own layout dir in `.lpm` + `node_modules/.prisma` for
//! a hoisted `@prisma/client` + known caches + temp),
//! network allowed by default, process-fork + exec allowed so
//! `node-gyp` children work.
//!
//! The profile is synthesized per-package — each invocation of a
//! lifecycle script renders its own profile whose `(subpath "...")`
//! entries are grounded in that package's `package_dir`, the
//! project root, and the host's `$HOME` + `$TMPDIR`. Extra writable
//! subpaths from `package.json > lpm > scripts > sandboxWriteDirs`
//! are appended to the `file-write*` allow list.

#![cfg(target_os = "macos")]

use crate::secret_paths::{SECRET_FILE_EXTENSIONS, SECRET_LITERAL_PATHS, SECRET_SUBPATH_DIRS};
use crate::workspace_folders::{
    BUILD_CACHE_NAMES, STATE_NAMES, TOP_LEVEL_BUILD_CACHE_NAMES, WorkspaceFolders, folded,
};
use crate::{SandboxError, SandboxSpec};
use std::path::{Path, PathBuf};

/// Render the Enforce-mode Seatbelt profile for the given
/// [`SandboxSpec`]. The returned string is safe to pass to
/// `sandbox-exec -p`.
///
/// Profile layout: deny-by-default, then an explicit `file-read*`
/// allow list, an explicit `file-write*` allow list, unrestricted
/// network, process spawn, and the mach / sysctl primitives
/// node-gyp needs.
#[cfg(test)]
pub(crate) fn render_profile(
    spec: &SandboxSpec,
    deny_outbound_network: bool,
) -> Result<String, SandboxError> {
    render_profile_with_isolation(spec, deny_outbound_network, false)
}

#[cfg(test)]
pub(crate) fn render_profile_with_isolation(
    spec: &SandboxSpec,
    deny_outbound_network: bool,
    build_cache_isolation: bool,
) -> Result<String, SandboxError> {
    render_profile_with_toolchain(spec, deny_outbound_network, build_cache_isolation, None)
}

/// The Apple developer directory a profile grants, and how much of it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AppleDeveloper<'a> {
    pub(crate) dir: &'a Path,
    /// For build tools: Xcode's whole bundle readable and its developer
    /// directory runnable. Otherwise only its compilers run.
    pub(crate) build_tools: bool,
}

const COMMAND_LINE_TOOLS: &str = "/Library/Developer/CommandLineTools";

pub(crate) fn render_profile_with_toolchain(
    spec: &SandboxSpec,
    deny_outbound_network: bool,
    build_cache_isolation: bool,
    apple_developer: Option<AppleDeveloper<'_>>,
) -> Result<String, SandboxError> {
    render_profile_widening(
        spec,
        deny_outbound_network,
        build_cache_isolation,
        apple_developer,
        DependencyWidening::Estimated,
    )
    .map(|(profile, _)| profile)
}

/// How many of the spec's dependency package roots
/// ([`SandboxSpec::dependency_package_roots`]) a profile grants whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DependencyWidening {
    /// Only as many as the dependency rules need to stay within
    /// [`READ_RULES_LIMIT`], past which the kernel takes no profile. The
    /// macOS backend then tries the profile, and grants one root more while
    /// the kernel finds it too large.
    Estimated,
    /// The given number, those that hold the most rule bytes first.
    Roots(usize),
}

/// How a profile granted its dependency folders.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DependencyReads {
    /// Package roots granted whole, each with how many of the folders it
    /// holds.
    pub(crate) widened: Vec<(PathBuf, usize)>,
    /// Package roots that hold dependency folders, which could be.
    pub(crate) widenable: usize,
}

/// [`render_profile_with_toolchain`], granting dependency package roots
/// whole as `widening` says.
pub(crate) fn render_profile_widening(
    spec: &SandboxSpec,
    deny_outbound_network: bool,
    build_cache_isolation: bool,
    apple_developer: Option<AppleDeveloper<'_>>,
    widening: DependencyWidening,
) -> Result<(String, DependencyReads), SandboxError> {
    let developer_dir = apple_developer
        .map(|apple| {
            let dir = if apple.dir == Path::new(COMMAND_LINE_TOOLS) {
                Some(apple.dir.to_path_buf())
            } else {
                lpm_common::platform::macos_developer_dir(apple.dir)
                    .filter(|dir| xcode_bundle(dir).is_some())
            };
            dir.map(|dir| (dir, apple.build_tools))
                .ok_or_else(|| SandboxError::InvalidSpec {
                    reason: "Apple developer directory must be an Xcode bundle's \
                             Contents/Developer or the Command Line Tools"
                        .into(),
                })
        })
        .transpose()?;
    // Canonicalize base paths so Seatbelt rules match against the
    // same form the kernel uses at enforcement time. macOS symlinks
    // `/var` -> `/private/var`, `/tmp` -> `/private/tmp`, and
    // `$TMPDIR` resolves under `/private/var/folders/...`. Seatbelt
    // does NOT resolve symlinks inside `(subpath ...)` rules; a rule
    // spelled `/var/folders/x` does not match an enforcement-time
    // request for `/private/var/folders/x`. Confirmed empirically.
    //
    // Canonicalize only the base paths (which must exist on the
    // host) — their subpaths are constructed from the canonical
    // bases below so `.cache`, `.prisma`, etc. get the right prefix
    // whether or not those subpaths exist yet.
    let canon_package_dir = canonicalize_or_passthrough(&spec.package_dir, "package_dir")?;
    let canon_project_dir = canonicalize_or_passthrough(&spec.project_dir, "project_dir")?;
    let canon_home_dir = canonicalize_or_passthrough(&spec.home_dir, "home_dir")?;
    let canon_tmpdir = canonicalize_or_passthrough(&spec.tmpdir, "tmpdir")?;

    let package_dir = quoted_path(&canon_package_dir, "package_dir")?;

    let home_cache = quoted_path(&canon_home_dir.join(".cache"), "home_dir/.cache")?;
    let home_node_gyp = quoted_path(&canon_home_dir.join(".node-gyp"), "home_dir/.node-gyp")?;
    let home_library_node_gyp = quoted_path(
        &canon_home_dir
            .join("Library")
            .join("Caches")
            .join("node-gyp"),
        "home_dir/Library/Caches/node-gyp",
    )?;
    let home_npm = quoted_path(&canon_home_dir.join(".npm"), "home_dir/.npm")?;
    let macos_tool_cache_paths: Vec<PathBuf> = crate::macos_tool_cache_dirs(spec)
        .into_iter()
        .map(|path| match path.strip_prefix(&spec.home_dir) {
            Ok(rel) => canon_home_dir.join(rel),
            Err(_) => path,
        })
        .collect();
    let macos_tool_caches: Vec<String> = macos_tool_cache_paths
        .iter()
        .map(|path| quoted_path(path, "home_dir/Library/Caches tool cache"))
        .collect::<Result<Vec<_>, _>>()?;
    let home_nvm = quoted_path(
        &canon_home_dir.join(".nvm").join("versions"),
        "home_dir/.nvm/versions",
    )?;
    let home_volta_read_dirs: Vec<String> = [
        canon_home_dir.join(".volta").join("bin"),
        canon_home_dir.join(".volta").join("tools").join("user"),
        canon_home_dir.join(".volta").join("tools").join("image"),
        canon_home_dir
            .join(".volta")
            .join("tools")
            .join("inventory"),
    ]
    .iter()
    .map(|path| quoted_path(path, "home_dir/.volta runtime"))
    .collect::<Result<Vec<_>, _>>()?;
    let home_volta_hooks = quoted_path(
        &canon_home_dir.join(".volta").join("hooks.json"),
        "home_dir/.volta/hooks.json",
    )?;
    let tmpdir = quoted_path(&canon_tmpdir, "tmpdir")?;

    // node_modules/.prisma and the package dirs in .lpm are subpaths of
    // the canonical project_dir.
    let prisma_client_path = crate::hoisted_prisma_client_dir(
        &canon_project_dir,
        &canon_package_dir,
        &spec.package_name,
    );
    let prisma_client = prisma_client_path
        .as_deref()
        .map(|path| quoted_path(path, "project_dir/node_modules/.prisma"))
        .transpose()?;
    let package_layout_path =
        crate::package_layout_write_dir(&canon_project_dir, &canon_package_dir);
    let package_layout_dir = package_layout_path
        .as_deref()
        .map(|path| quoted_path(path, "package layout directory"))
        .transpose()?;
    // Render each gyp scratch dir literally without canonicalizing the leaf so
    // a symlink left behind by a crashed script cannot redirect Seatbelt grants.
    let gyp_target_paths: Vec<PathBuf> = crate::gyp_target_write_dirs(spec);
    let gyp_target_dirs: Vec<String> = gyp_target_paths
        .iter()
        .map(|path| quoted_path(path, "gyp target scratch directory"))
        .collect::<Result<Vec<_>, _>>()?;

    // Extra writable dirs are already filesystem-resolved effective
    // paths. Rendering that exact spelling preserves the validator's
    // containment decision instead of independently resolving the
    // untrusted manifest spelling again in the backend.
    let mut extras = Vec::with_capacity(spec.extra_write_dirs.len());
    for (i, p) in spec.extra_write_dirs.iter().enumerate() {
        if !p.is_absolute() {
            return Err(SandboxError::ProfileRenderFailed {
                reason: format!(
                    "extra_write_dirs[{i}] must be absolute at render time, got {}",
                    p.display()
                ),
            });
        }
        let field = format!("extra_write_dirs[{i}]");
        extras.push(quoted_path(p, &field)?);
    }

    // The socket rules add about 400 bytes, plus each approved socket's path,
    // and the broker port-block outbound/bind denies add ~3.2 KiB.
    let network_services = if deny_outbound_network {
        NETWORK_SERVICE_REFUSAL.len()
    } else {
        0
    };
    let mut out = String::with_capacity(
        10240
            + APP_CONTROL_REFUSAL.len()
            + CODE_LAUNCHING_SERVICE_REFUSAL.len()
            + XCODE_SERVICE_REFUSAL.len()
            + BROKER_NETWORK_BYPASS_SERVICE_REFUSAL.len()
            + BUNDLED_XPC_SERVICE_REFUSAL.len()
            + network_services
            + 128 * extras.len()
            + 128 * spec.unix_socket_connect_allow.len()
            + spec
                .dependency_read_dirs
                .iter()
                .map(|path| path.as_os_str().len())
                .sum::<usize>()
                .min(READ_RULES_LIMIT),
    );
    out.push_str("(version 1)\n");
    out.push_str("(deny default)\n");
    out.push('\n');

    // file-read-metadata broadly. Required for path traversal: a
    // script doing `mkdir -p $HOME/.cache/tool` needs to stat each
    // path component from `/` down to `.cache`'s parent. Without
    // broad metadata, the traversal denies on intermediate dirs
    // (`/private`, `/private/var`, etc.) regardless of what file-
    // read* narrows. Apple's own `bsd.sb` uses this pattern for
    // the same reason.
    //
    // Metadata != data: `cat ~/.ssh/id_rsa` still fails because
    // `file-read-data` for that path stays denied. Escape-corpus
    // tests confirm the secret-contents guard holds.
    out.push_str("(allow file-read-metadata)\n");
    out.push('\n');

    let workspace_regex_bytes = render_workspace_folders(&mut out, spec);
    let dependency_reads = render_dependency_reads(
        &mut out,
        spec,
        READ_RULES_LIMIT.saturating_sub(workspace_regex_bytes),
        widening,
    )?;

    out.push_str("(allow file-read*\n");
    // Stat-the-root is required by the dyld loader on macOS; without
    // this entry even `/usr/bin/true` fails to launch under a
    // deny-default profile.
    out.push_str("  (literal \"/\")\n");
    push_subpath_rule(&mut out, &package_dir);
    for path in &gyp_target_dirs {
        push_subpath_rule(&mut out, path);
    }
    let mut all_canon_source_dirs: Vec<PathBuf> = spec
        .source_read_dirs
        .iter()
        .map(|path| canonicalize_or_passthrough(path, "source read directory"))
        .collect::<Result<Vec<_>, _>>()?;
    all_canon_source_dirs.sort();
    all_canon_source_dirs.dedup();
    let mut minimal_source_dirs: Vec<PathBuf> = Vec::with_capacity(all_canon_source_dirs.len());
    for path in &all_canon_source_dirs {
        if !minimal_source_dirs
            .iter()
            .any(|ancestor| path.starts_with(ancestor))
        {
            minimal_source_dirs.push(path.clone());
        }
    }
    for path in &minimal_source_dirs {
        push_subpath_rule(&mut out, &quoted_path(path, "source read directory")?);
    }
    if build_cache_isolation {
        push_subpath_rule(&mut out, &home_node_gyp);
        push_subpath_rule(&mut out, &home_library_node_gyp);
    } else {
        let read_files: std::collections::BTreeSet<_> = spec.secret_read_allow.iter().collect();
        for path in crate::project_reads::allowed_project_reads(spec) {
            let quoted = quoted_path(&path, "project read path")?;
            let filter = if read_files.contains(&path) || path.is_file() {
                "literal"
            } else {
                "subpath"
            };
            push_filter_rule(&mut out, filter, &quoted);
        }
        for path in extras
            .iter()
            .chain([&home_cache, &home_node_gyp, &home_npm])
            .chain(macos_tool_caches.iter())
        {
            push_subpath_rule(&mut out, path);
        }
    }
    push_subpath_rule(&mut out, &tmpdir);
    out.push_str("  (subpath \"/usr\")\n");
    out.push_str("  (subpath \"/bin\")\n");
    out.push_str("  (subpath \"/sbin\")\n");
    out.push_str("  (subpath \"/System\")\n");
    // Rosetta runtime loader (`libRosettaRuntime`) required for launching
    // x86_64 binaries (such as Intel Node) on Apple Silicon.
    out.push_str("  (subpath \"/Library/Apple/usr/libexec/oah\")\n");
    out.push_str("  (subpath \"/Library/Developer/CommandLineTools\")\n");
    // The Command Line Tools are readable above. For build tools, `xcrun`
    // asks Xcode's `xcodebuild` where a tool is, which loads frameworks and
    // plug-ins from across the bundle; compilers alone need the developer
    // directory and the frameworks it shares.
    if let Some((path, build_tools)) = &developer_dir
        && let Some(bundle) = xcode_bundle(path)
    {
        if *build_tools {
            push_subpath_rule(&mut out, &quoted_path(bundle, "Xcode bundle")?);
        } else {
            push_subpath_rule(&mut out, &quoted_path(path, "apple_developer_dir")?);
            let frameworks = bundle.join("Contents/SharedFrameworks");
            push_subpath_rule(
                &mut out,
                &quoted_path(&frameworks, "Apple shared frameworks")?,
            );
        }
    }
    out.push_str("  (subpath \"/Library/Preferences\")\n");
    // Apple Silicon Homebrew binaries resolve from /opt/homebrew/bin
    // into the versioned Cellar and load formula libraries through
    // /opt/homebrew/opt. Homebrew Node also loads the OpenSSL formula's
    // startup configuration. Keep the allowlist to these runtime paths;
    // other Homebrew configuration and state stay denied.
    out.push_str("  (subpath \"/opt/homebrew/bin\")\n");
    out.push_str("  (subpath \"/opt/homebrew/Cellar\")\n");
    out.push_str("  (subpath \"/opt/homebrew/opt\")\n");
    out.push_str("  (regex #\"^/opt/homebrew/etc/openssl(@[0-9.]+)?(/|$)\")\n");
    out.push_str("  (subpath \"/opt/homebrew/etc/ca-certificates\")\n");
    out.push_str("  (subpath \"/private/etc\")\n");
    out.push_str("  (subpath \"/private/var/db/dyld\")\n");
    out.push_str("  (subpath \"/private/var/db/timezone\")\n");
    // `/private/var/select/sh` is consulted by `/bin/sh` on startup
    // to locate the user's preferred shell binary. Without this
    // read allow, shell scripts emit a spurious "Error opening
    // /private/var/select/sh: Operation not permitted" on stderr.
    // Harmless as a functional matter but alarming for users — deny
    // here produces an actionable test-fixture false negative.
    out.push_str("  (subpath \"/private/var/select\")\n");
    // Broad /dev read covers /dev/fd/*, /dev/stdin/stdout/stderr, and
    // the tty + random devices shells and coreutils commonly touch.
    // /dev has no secrets (raw disks etc. would need additional
    // iokit-open narrowing to expose, and those aren't granted here).
    out.push_str("  (subpath \"/dev\")\n");
    push_subpath_rule(&mut out, &home_nvm);
    for volta_dir in &home_volta_read_dirs {
        push_subpath_rule(&mut out, volta_dir);
    }
    out.push_str(&format!("  (literal {home_volta_hooks})\n"));
    out.push_str(")\n");
    out.push('\n');

    // Protected files can also occur below writable dependency and tool-cache roots.
    // Specific approved files override these denials; full reads authorize the project.
    if !spec.read_project_full {
        render_secret_denies(&mut out, &canon_project_dir)?;
    }
    let (single_deny_dirs, sibling_parent_dirs) =
        partition_source_dirs_for_secret_denies(&all_canon_source_dirs);
    let (inner_sibling_parents, outer_sibling_parents): (Vec<&PathBuf>, Vec<&PathBuf>) =
        sibling_parent_dirs
            .iter()
            .partition(|parent| parent.starts_with(&canon_project_dir));
    for parent in &outer_sibling_parents {
        render_sibling_parent_secret_denies(&mut out, parent)?;
    }
    if !build_cache_isolation
        && !outer_sibling_parents.is_empty()
        && spec.read_project_full
        && outer_sibling_parents
            .iter()
            .any(|parent| canon_project_dir.starts_with(parent))
    {
        out.push_str("(allow file-read*\n");
        push_subpath_rule(
            &mut out,
            &quoted_path(&canon_project_dir, "full-read project dir")?,
        );
        out.push_str(")\n");
    }
    for parent in &inner_sibling_parents {
        render_sibling_parent_secret_denies(&mut out, parent)?;
    }
    for path in &single_deny_dirs {
        if !spec.read_project_full || path != &canon_project_dir {
            render_secret_denies(&mut out, path)?;
        }
    }
    // Keychain files stay unreadable wherever a script has read access,
    // except the system's own, which certificate trust needs.
    out.push_str("(deny file-read* (regex #\"");
    out.push_str(KEYCHAIN_FILE_SUFFIX);
    out.push_str("$\"))\n");
    out.push_str("(allow file-read* (regex #\"^/System/Library/Keychains/[^/]+");
    out.push_str(KEYCHAIN_FILE_SUFFIX);
    out.push_str("$\"))\n");
    render_secret_read_allow_overrides(&mut out, &spec.secret_read_allow)?;
    out.push('\n');

    // file-write*: narrow but covers the greens. Must contain the
    // package's own store dir (the compat corpus tests write markers
    // here), `node_modules/.prisma` only for a hoisted `@prisma/client`
    // (prisma generate beside it), the running
    // package's own layout directory in `.lpm` (the rest of `.lpm` is
    // LPM's state or other packages), `~/.cache` + `~/.node-gyp` +
    // `~/.npm` (tooling caches), and per-script scratch directory.
    // `/dev/null` permits shell redirection.
    out.push_str("(allow file-write*\n");
    push_subpath_rule(&mut out, &package_dir);
    for path in &gyp_target_dirs {
        push_subpath_rule(&mut out, path);
    }
    if !build_cache_isolation {
        if let Some(path) = &prisma_client {
            push_subpath_rule(&mut out, path);
        }
        if let Some(path) = &package_layout_dir {
            push_subpath_rule(&mut out, path);
        }
        push_subpath_rule(&mut out, &home_cache);
        push_subpath_rule(&mut out, &home_node_gyp);
        push_subpath_rule(&mut out, &home_npm);
        for path in &macos_tool_caches {
            push_subpath_rule(&mut out, path);
        }
    }
    push_subpath_rule(&mut out, &tmpdir);
    out.push_str("  (literal \"/dev/null\")\n");
    out.push_str("  (literal \"/dev/tty\")\n");
    if !build_cache_isolation {
        for e in &extras {
            push_subpath_rule(&mut out, e);
        }
    }
    out.push_str(")\n");
    // A keychain file in a directory the script can write stays put, so a
    // rename can't take it out of the read deny above.
    out.push_str("(deny file-write* (regex #\"");
    out.push_str(KEYCHAIN_FILE_SUFFIX);
    out.push_str("$\"))\n");
    out.push('\n');

    // Network denial is opt-in, not default. The default posture
    // (filesystem + env containment, network allowed) is the baseline;
    // strict mode (`deny_outbound_network = true`) drops the
    // `(allow network*)` line so the profile's `(deny default)`
    // opener covers every socket / bind / connect operation.
    //
    // The strict path has NO loopback exemption — lifecycle scripts
    // that legitimately need network under strict go through
    // `--no-sandbox`, `trustedDependencies`, or by dropping back to
    // `mode = "default"`.
    //
    if !deny_outbound_network {
        out.push_str("(allow network*)\n");
        let own_socket_dirs: Vec<&str> = if build_cache_isolation {
            vec![&package_dir, &tmpdir]
        } else {
            [&package_dir, &tmpdir]
                .into_iter()
                .chain(extras.iter())
                .map(String::as_str)
                .collect()
        };
        let mut writable_roots = vec![canon_package_dir, canon_tmpdir];
        writable_roots.extend(gyp_target_paths.iter().cloned());
        if !build_cache_isolation {
            writable_roots.extend(prisma_client_path.iter().cloned());
            writable_roots.extend(package_layout_path.iter().cloned());
            writable_roots
                .extend([".cache", ".node-gyp", ".npm"].map(|dir| canon_home_dir.join(dir)));
            writable_roots.extend(macos_tool_cache_paths.iter().cloned());
            writable_roots.extend(spec.extra_write_dirs.iter().cloned());
        }
        render_unix_socket_rules(
            &mut out,
            &own_socket_dirs,
            if build_cache_isolation {
                &[]
            } else {
                &spec.unix_socket_connect_allow
            },
            &writable_roots,
        );
    }
    // Always deny outbound connects and local binds on LPM's reserved loopback
    // credential-broker port block (23552..=23615) in every posture — emitted
    // after every network allow and also in strict mode so strict log-only
    // derives from it and keeps both denies enforced.
    render_broker_port_block_denies(&mut out);

    // node-gyp + electron-rebuild fork helper processes + basic
    // process-info introspection the dynamic linker + libSystem
    // call into. We keep the `process*` wildcard for fork/exec/info
    // but layer narrower denies on top — SBPL is last-match-wins,
    // so any deny rule emitted AFTER the wildcard overrides for
    // the specific operations it names.
    //
    // NB: SBPL does not expose `process-set-pgid` as an operation
    // name (it is not in the Seatbelt grammar; sandbox-exec rejects
    // it with "unbound variable: process-set-pgid"). A descendant that
    // leaves its process group is still found through the per-spawn
    // mark `seatbelt_tree` appends to this profile.
    out.push_str("(allow process*)\n");
    // Block process-exec to the macOS automation / privilege-escalation
    // surfaces. `osascript` reaches every AppleScript-controllable app
    // through mach-lookup (which we still need to allow for libSystem),
    // `security` is the Keychain CLI, `sudo`/`su` are explicit privilege
    // boundary crossers, `open` launches GUI apps with the user's full
    // session, `codesign` is a write-capable signing oracle, `installer` and
    // `installer-core` have a daemon install a package and run its scripts,
    // `pluginkit` records extensions for the system to run, and `shortcuts`
    // runs the user's shortcuts outside the sandbox. None
    // of these are legitimate post-install needs; package authors
    // wanting GUI automation should not be reaching for `osascript`
    // from a lifecycle script.
    out.push_str("(deny process-exec\n");
    out.push_str("  (literal \"/usr/bin/osascript\")\n");
    out.push_str("  (literal \"/usr/bin/security\")\n");
    out.push_str("  (literal \"/usr/bin/sudo\")\n");
    out.push_str("  (literal \"/usr/bin/su\")\n");
    out.push_str("  (literal \"/usr/bin/open\")\n");
    out.push_str("  (literal \"/usr/bin/codesign\")\n");
    out.push_str("  (literal \"/usr/sbin/installer\")\n");
    out.push_str("  (literal \"/usr/libexec/installer-core\")\n");
    out.push_str("  (literal \"/usr/bin/pluginkit\")\n");
    out.push_str("  (literal \"/usr/bin/shortcuts\")\n");
    out.push_str("  (subpath \"/Applications\")\n");
    out.push_str(")\n");
    // `/usr/bin` forwards `cc`, `make`, `python3` and `git` to the selected
    // developer directory. Xcode's sits under `/Applications`, refused above,
    // so its compilers, or for build tools its whole developer directory,
    // are allowed back. That isn't a boundary within the bundle: a script
    // that can read Xcode can copy any of its programs into its own
    // directory and run them there. XCODE_SERVICE_REFUSAL keeps those
    // programs from acting outside the sandbox.
    if let Some((path, build_tools)) = &developer_dir {
        let tools = match (xcode_bundle(path).is_some(), *build_tools) {
            (true, true) => path.clone(),
            (true, false) => path.join("Toolchains"),
            (false, _) => path.join("usr/bin"),
        };
        let quoted = quoted_path(&tools, "Apple developer tools directory")?;
        out.push_str("(allow process-exec (subpath ");
        out.push_str(&quoted);
        out.push_str("))\n");
    }
    // Signals stay within this spawn's processes. Otherwise a script could
    // kill the LPM process that would end its tree, or the user's others.
    out.push_str("(allow signal (target same-sandbox))\n");
    // Mach lookups + sysctl reads the dynamic linker + libSystem
    // need. IOKit usage comes from libsystem (device enumeration
    // during locale init and similar); without it even /usr/bin/true
    // fails to load on recent macOS releases.
    out.push_str("(allow mach-lookup)\n");
    out.push_str(APP_CONTROL_REFUSAL);
    // The pasteboard is only a Mach service. Without this a script could
    // read a password just copied, or swap the command the user is about
    // to paste into a shell.
    out.push_str("(deny mach-lookup (global-name \"com.apple.pasteboard.1\"))\n");
    // Data Protection keychain items are served by secd over XPC, not read
    // from files, so the `~/Library/Keychains` read deny doesn't cover them.
    // Denying the services keeps every binary a script runs away from them,
    // whatever its entitlements, which a check inside that binary couldn't.
    // The mark that follows lets a refused `lpm` say which sandbox refused it.
    out.push_str("(deny mach-lookup\n");
    for service in lpm_common::platform::MACOS_KEYCHAIN_MACH_SERVICES {
        out.push_str("  (global-name \"");
        out.push_str(service);
        out.push_str("\")\n");
    }
    out.push_str("  (global-name \"");
    out.push_str(lpm_broker_protocol::AGENT_MACH_SERVICE);
    out.push_str("\")\n");
    out.push_str("  (global-name \"");
    out.push_str(lpm_broker_protocol::AGENT_MANAGE_MACH_SERVICE);
    out.push_str("\")\n");
    out.push_str("  (global-name \"");
    out.push_str(
        lpm_common::platform::MACOS_LIFECYCLE_SANDBOX_MARK
            .to_str()
            .expect("the mark is ASCII"),
    );
    out.push_str("\")\n");
    out.push_str(")\n");
    out.push_str(CODE_LAUNCHING_SERVICE_REFUSAL);
    out.push_str(XCODE_SERVICE_REFUSAL);
    out.push_str(BROKER_NETWORK_BYPASS_SERVICE_REFUSAL);
    if deny_outbound_network {
        out.push_str(NETWORK_SERVICE_REFUSAL);
    }
    out.push_str("(allow sysctl-read)\n");
    out.push_str("(allow iokit-open)\n");
    out.push_str(BUNDLED_XPC_SERVICE_REFUSAL);

    Ok((out, dependency_reads))
}

/// The Xcode bundle a developer directory belongs to, when it is Xcode's
/// `Contents/Developer` rather than the Command Line Tools.
fn xcode_bundle(developer_dir: &Path) -> Option<&Path> {
    developer_dir
        .ends_with("Contents/Developer")
        .then(|| developer_dir.parent().and_then(Path::parent))
        .flatten()
        .filter(|bundle| {
            bundle
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("app"))
        })
}

/// The Unix-socket connects a script may make when the network is allowed.
/// A local service behind a socket acts with the user's own authority, and
/// the sockets of the user's other programs share `$TMPDIR` and `/tmp`, so
/// only the script's own directories, the system resolver and sockets the
/// user approved stay reachable. Seatbelt matches a socket's resolved path,
/// so a link to a socket elsewhere is refused too.
///
/// An approved socket is allowed by the path it resolves to when the profile
/// is built. One that resolves through a link a script could have written,
/// in `writable_roots`, is left out: an earlier script could have pointed it
/// at another service. So is a relative path, and one whose path can't be
/// resolved or rendered. Build-cache isolation approves none.
///
/// A socket inside a directory scripts may write, such as `~/.cache`, stays
/// within reach: a script can move it, or the directory holding it, into its
/// own temporary directory, and Seatbelt checks a rename against the moved
/// entry, not what it contains. Containment here covers the services that
/// keep their sockets elsewhere: `/tmp`, the user's `$TMPDIR`, `/var/run`,
/// the container runtimes' and agents' own directories.
fn render_unix_socket_rules(
    out: &mut String,
    own_socket_dirs: &[&str],
    approved: &[PathBuf],
    writable_roots: &[PathBuf],
) {
    out.push_str(UNIX_SOCKET_REFUSAL);
    out.push_str("(allow network-outbound\n");
    for socket in SYSTEM_SOCKETS {
        out.push_str("  (remote unix-socket (path-literal \"");
        out.push_str(socket);
        out.push_str("\"))\n");
    }
    for dir in own_socket_dirs {
        out.push_str("  (remote unix-socket (subpath ");
        out.push_str(dir);
        out.push_str("))\n");
    }
    let mut rendered = std::collections::BTreeSet::new();
    for socket in approved {
        match approved_socket_rule_path(socket, writable_roots) {
            Ok(quoted) => {
                if !rendered.contains(&quoted) {
                    out.push_str("  (remote unix-socket (path-literal ");
                    out.push_str(&quoted);
                    out.push_str("))\n");
                    rendered.insert(quoted);
                }
            }
            Err(reason) => tracing::warn!(
                "lifecycle scripts can't reach the approved socket {}: {reason}",
                socket.display()
            ),
        }
    }
    out.push_str(")\n");
}

/// Denies both `network-outbound` and `network-bind` on the entire frozen
/// Level-3 broker port block (`23552..=23615`) as one grouped rule each.
/// Rendered after every network allow and kept enforced in log-only profiles.
fn render_broker_port_block_denies(out: &mut String) {
    use std::fmt::Write as _;
    out.push_str("(deny network-outbound\n");
    for port in lpm_broker_protocol::PORT_BLOCK_START..=lpm_broker_protocol::PORT_BLOCK_END {
        let _ = writeln!(out, "  (remote ip \"*:{port}\")");
    }
    out.push_str(")\n");
    out.push_str("(deny network-bind\n");
    for port in lpm_broker_protocol::PORT_BLOCK_START..=lpm_broker_protocol::PORT_BLOCK_END {
        let _ = writeln!(out, "  (local ip \"*:{port}\")");
    }
    out.push_str(")\n");
}

/// The quoted path an approved socket is allowed by, or why it isn't.
fn approved_socket_rule_path(socket: &Path, writable_roots: &[PathBuf]) -> Result<String, String> {
    if !socket.is_absolute() {
        return Err("only an absolute path names a socket".to_owned());
    }
    if let Some(link) = link_under(socket, writable_roots) {
        return Err(format!(
            "it resolves through {}, a link lifecycle scripts can change",
            link.display()
        ));
    }
    let canonical = std::fs::canonicalize(socket).map_err(|error| error.to_string())?;
    quoted_path(&canonical, "approved socket").map_err(|error| error.to_string())
}

/// The first link along `path` that sits in one of `writable_roots`.
fn link_under(path: &Path, writable_roots: &[PathBuf]) -> Option<PathBuf> {
    let mut prefix = PathBuf::with_capacity(path.as_os_str().len());
    for component in path.components() {
        prefix.push(component);
        let is_link = std::fs::symlink_metadata(&prefix)
            .is_ok_and(|metadata| metadata.file_type().is_symlink());
        if !is_link {
            continue;
        }
        let location = prefix
            .parent()
            .and_then(|parent| std::fs::canonicalize(parent).ok())
            .zip(prefix.file_name())
            .map(|(parent, name)| parent.join(name));
        if location
            .as_ref()
            .is_some_and(|location| writable_roots.iter().any(|root| location.starts_with(root)))
        {
            return location;
        }
    }
    None
}

/// The rule that refuses every Unix socket the allowlist after it doesn't
/// name. The log-only profile reports such connects instead.
const UNIX_SOCKET_REFUSAL: &str = "(deny network-outbound (remote unix-socket))\n";
const UNIX_SOCKET_REPORT: &str = "(allow (with report) network-outbound (remote unix-socket))\n";

/// Declares the Mach services strict mode refuses, with the rule that
/// refuses them and the rule log-only reports them with instead, from one
/// list of names.
macro_rules! strict_network_services {
    ($($name:literal),+ $(,)?) => {
        #[cfg(test)]
        pub(crate) const STRICT_NETWORK_SERVICES: &[&str] = &[$($name),+];
        const NETWORK_SERVICE_REFUSAL: &str =
            concat!("(deny mach-lookup\n", $("  (global-name \"", $name, "\")\n",)+ ")\n");
        const NETWORK_SERVICE_REPORT: &str = concat!(
            "(allow (with report) mach-lookup\n",
            $("  (global-name \"", $name, "\")\n",)+
            ")\n"
        );
    };
}

/// Every posture refuses opening an app through LaunchServices, sending
/// Apple Events and posting synthetic input events. `(deny default)` refuses
/// them already; naming them keeps them refused in log-only, where an app a
/// package ships, opened or driven that way, would run outside the sandbox
/// with the user's full authority and reach what log-only still protects,
/// and typed input could drive the user's terminal.
const APP_CONTROL_REFUSAL: &str = "(deny lsopen)\n(deny appleevent-send)\n(deny hid-control)\n";

/// Every posture refuses the services that run, install or record code for
/// their caller, outside its sandbox. None is needed for install-time work,
/// and log-only keeps the refusal, like the Keychain's. Looking apps up in
/// LaunchServices (`com.apple.lsd.mapdb`) still works.
const CODE_LAUNCHING_SERVICE_REFUSAL: &str = concat!(
    "(deny mach-lookup\n",
    // Background and login items, which launchd starts at once and at every
    // login:
    "  (global-name \"com.apple.backgroundtaskmanagement\")\n",
    "  (global-name \"com.apple.backgroundtaskmanagement.agent\")\n",
    "  (global-name \"com.apple.backgroundtaskmanagement.registrar\")\n",
    "  (global-name \"com.apple.backgroundtaskmanagement.sfl\")\n",
    "  (global-name \"com.apple.backgroundtaskmanagementagent\")\n",
    "  (global-name \"com.apple.backgroundtaskmanagementd\")\n",
    "  (global-name \"com.apple.coreservices.sharedfilelistd\")\n",
    "  (global-name \"com.apple.coreservices.sharedfilelistd.xpc\")\n",
    "  (global-name \"com.apple.xpc.loginitemregisterd\")\n",
    "  (global-name \"com.apple.xpc.smd\")\n",
    // LaunchServices, which opens apps and records the files and URLs an app
    // claims, so that opening one later runs it. `(deny lsopen)` is what
    // refuses an open; these refuse the services an open or a record goes
    // through, CoreServicesUIAgent's included:
    "  (global-name \"com.apple.coreservices.launchservicesd\")\n",
    "  (global-name \"com.apple.coreservices.quarantine-resolver\")\n",
    "  (global-name \"com.apple.lsd.modifydb\")\n",
    "  (global-name \"com.apple.lsd.open\")\n",
    "  (global-name \"com.apple.lsd.openurl\")\n",
    // PlugInKit, which records a plug-in or app extension with LaunchServices
    // through its own access, for the system to run later:
    "  (global-name \"com.apple.pluginkit.pkd\")\n",
    // Shortcuts, which runs the user's shortcuts in its own processes:
    "  (global-name \"com.apple.shortcuts\")\n",
    "  (global-name \"com.apple.shortcuts.systemshortcutservice.runner\")\n",
    "  (global-name \"com.apple.siri.VoiceShortcuts.xpc\")\n",
    "  (global-name \"com.apple.siriactionsd\")\n",
    "  (global-name \"com.apple.siriactionsd.xpc\")\n",
    // The installer daemons, which run a package's scripts and write its
    // payload as root, and the one that offers to install the Command Line
    // Tools when a developer tool is missing:
    "  (global-name \"com.apple.dt.CommandLineTools.installondemand\")\n",
    "  (global-name \"com.apple.installd\")\n",
    "  (global-name \"com.apple.installd.user\")\n",
    "  (global-name \"com.apple.package-script-service\")\n",
    "  (global-name \"com.apple.system_installd\")\n",
    // Xcode's device and simulator services, which run programs on paired
    // devices and in simulators, whose processes run on this Mac:
    "  (global-name \"com.apple.CoreDevice.CoreDeviceService\")\n",
    "  (global-name \"com.apple.CoreDevice.remotepairingd\")\n",
    "  (global-name \"com.apple.CoreSimulator.CoreSimulatorService\")\n",
    ")\n"
);

/// Every posture refuses the daemons Xcode's own tools drive: testing,
/// previews, device pairing, the Mac's Game Mode policy, asset and cryptex
/// downloads, Rosetta updates, UI automation and the bridge to a running
/// Xcode's agent tools. A script that can read Xcode
/// can run those tools, or copies of them, with their entitlements, so these
/// refusals, not the profile's exec rules, keep it from changing the system
/// through them. Building needs none of them. Apple's system profile allows
/// every process the automation-mode reader, which stays allowed.
const XCODE_SERVICE_REFUSAL: &str = concat!(
    "(deny mach-lookup\n",
    "  (global-name \"com.apple.CoreSimulator.simdiskimaged\")\n",
    "  (global-name \"com.apple.PairingManager\")\n",
    "  (global-name \"com.apple.RosettaUpdateService\")\n",
    "  (global-name \"com.apple.dt.RemotePairingDataVaultHelper\")\n",
    "  (global-name \"com.apple.dt.automationmode\")\n",
    "  (global-name \"com.apple.dt.automationmode.writer\")\n",
    "  (global-name-prefix \"com.apple.dt.mcpbridge\")\n",
    "  (global-name-prefix \"com.apple.dt.previewsd\")\n",
    "  (global-name-prefix \"com.apple.dt.xctestd.\")\n",
    "  (global-name-prefix \"com.apple.gamepolicyd\")\n",
    "  (global-name-prefix \"com.apple.mobileasset\")\n",
    "  (global-name \"com.apple.oahd\")\n",
    "  (global-name \"com.apple.security.cryptex.xpc\")\n",
    "  (global-name \"com.apple.security.cryptexd\")\n",
    "  (global-name-prefix \"com.apple.testmanagerd\")\n",
    ")\n"
);

/// Every posture refuses XPC services bundled in an app or framework.
/// launchd starts such a service as its own job, outside the script's
/// sandbox: a package that ships an app with its own service would run code
/// with the user's full authority, and system frameworks' services make
/// requests for any caller without App Sandbox entitlements. Log-only keeps
/// the refusal, like the Keychain's, since an escaped service could reach
/// what log-only still protects.
///
/// No service can be allowed back by name, Apple's included: a bundle names
/// its own services, so a package's app can bundle one under that name, and
/// launchd starts the app's copy for it. A rule allowing a global name
/// allows an XPC service of that name too, so this refusal is the profile's
/// last Mach rule: log-only's reports of the network services and the
/// per-spawn mark both allow global names.
pub(crate) const BUNDLED_XPC_SERVICE_REFUSAL: &str =
    "(deny mach-lookup (xpc-service-name-prefix \"\"))\n";

// System services reach the network for a client from their own process,
// outside its sandbox, so strict mode's network refusal has to name them.
// The first two groups are the services Apple's own profiles grant only with
// network access: `(system-network)` in system.sb and `(network-client)` in
// appsandbox-common.sb, and Kerberos's credential manager, which
// application.sb grants on the same terms. The rest fetch for a client
// although Apple doesn't gate them that way. Bundled XPC services are refused
// in every posture (BUNDLED_XPC_SERVICE_REFUSAL). Without these, a strict
// script can't evaluate certificate trust or query directory nodes; parsing
// certificates and resolving users and groups still work. AVFoundation and
// launchd's own job submission refuse a sandboxed client; the services that
// submit jobs for a client are refused in every posture
// (CODE_LAUNCHING_SERVICE_REFUSAL).
/// System services that can reach loopback broker ports from outside the
/// script's sandbox: background transfers, proxy auto-configuration, and
/// directory nodes. Refused in every posture (including log-only) so a script
/// cannot bypass the reserved port-block denies through them.
#[cfg(test)]
pub(crate) const BROKER_NETWORK_BYPASS_SERVICES: &[&str] = &[
    "com.apple.nsurlsessiond",
    "com.apple.nsurlsessiond-launchondemand",
    "com.apple.cfnetwork.cfnetworkagent",
    "com.apple.system.opendirectoryd.api",
];

const BROKER_NETWORK_BYPASS_SERVICE_REFUSAL: &str = concat!(
    "(deny mach-lookup\n",
    "  (global-name \"com.apple.nsurlsessiond\")\n",
    "  (global-name \"com.apple.nsurlsessiond-launchondemand\")\n",
    "  (global-name \"com.apple.cfnetwork.cfnetworkagent\")\n",
    "  (global-name \"com.apple.system.opendirectoryd.api\")\n",
    ")\n",
);

strict_network_services!(
    "com.apple.AppSSO.service-xpc",
    "com.apple.SystemConfiguration.PPPController",
    "com.apple.SystemConfiguration.SCNetworkReachability",
    "com.apple.dnssd.service",
    "com.apple.nehelper",
    "com.apple.nesessionmanager",
    "com.apple.networkd",
    "com.apple.networkscored",
    "com.apple.symptomsd",
    "com.apple.usymptomsd",
    // `(network-client)` adds:
    "com.apple.NetworkDiagnostic.agent",
    "com.apple.WebKit.PluginAgent",
    "com.apple.airportd",
    "com.apple.cfnetwork.AuthBrokerAgent",
    "com.apple.corewlan-xpc",
    "com.apple.nesessionmanager.content-filter",
    "com.apple.networkserviceproxy.fetch-token",
    // application.sb grants this one only with a network entitlement:
    "org.h5l.kcm",
    // Certificate issuer and revocation fetches, map searches and Safe Browsing lookups:
    "com.apple.trustd",
    "com.apple.trustd.agent",
    "com.apple.geod",
    "com.apple.Safari.SafeBrowsing.Service",
);

/// The system services a script reaches over a Unix socket: name
/// resolution, and the legacy syslog interface.
const SYSTEM_SOCKETS: [&str; 2] = ["/private/var/run/mDNSResponder", "/private/var/run/syslog"];

#[inline]
fn push_subpath_rule(out: &mut String, quoted: &str) {
    push_filter_rule(out, "subpath", quoted);
}

#[inline]
fn push_filter_rule(out: &mut String, filter: &str, quoted: &str) {
    out.push_str("  (");
    out.push_str(filter);
    out.push(' ');
    out.push_str(quoted);
    out.push_str(")\n");
}

/// Allows the spec's workspace folders and denies, by the shape of a path,
/// what each withholds ([`crate::workspace_folders`]): the secret catalog's
/// names, `.git`, LPM's project state and build caches at the depth each
/// is withheld at, all without regard to case, outside the installed
/// packages under its `node_modules`, and the nested projects the folders
/// name. A shape also covers what appears after the profile is made, and
/// the profile stays the same size however many files a folder holds.
///
/// Emitted before every other read allow: SBPL takes the last rule that
/// matches, so what the script reads for another reason (its own project,
/// its package, its dependency directories, scratch space, toolchains)
/// stays readable inside a withheld path. Folders go in levels, by how many
/// of the folders hold them: a folder granted inside another, such as a
/// publish directory inside a project the root withholds, is allowed after
/// the outer one's denials and denied what it withholds itself after
/// that. Folders of one level never hold one another, so a rule may name
/// several, their shared prefixes spelled once; the rules of a level are
/// cut to a size the kernel takes ([`REGEX_PATH_BUDGET`]). A folder, or a
/// nested project it withholds, that the profile can't spell isn't granted.
/// Returns the bytes of the regexes it wrote ([`READ_RULES_LIMIT`]).
fn render_workspace_folders(out: &mut String, spec: &SandboxSpec) -> usize {
    let resolved = WorkspaceFolders::of(spec);
    let mut levels: Vec<(Vec<&str>, Vec<&str>, Vec<String>)> = Vec::new();
    let mut holders: Vec<&Path> = Vec::new();
    for folder in &resolved.folders {
        let Some(text) = spelled_path(folder) else {
            continue;
        };
        let Some(excluded) = resolved
            .excluded_in(folder)
            .map(spelled_path)
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        // The folders come sorted, each directly followed by those inside it.
        while holders
            .last()
            .is_some_and(|holder| !folder.starts_with(holder))
        {
            holders.pop();
        }
        let level = holders.len();
        holders.push(folder);
        if levels.len() <= level {
            levels.resize_with(level + 1, Default::default);
        }
        levels[level].0.push(text);
        levels[level].1.extend(excluded);
        if let Some(below) = resolved.names_checked_below.get(folder) {
            levels[level]
                .2
                .extend(spanning_withheld_rule(text, folder, below));
        }
    }
    if levels.is_empty() {
        return 0;
    }
    let shape = withheld_shape();
    let mut regex_bytes = 0;
    let mut pattern = String::new();
    for (folders, excluded, spanning) in &mut levels {
        // Sorted by bytes, the paths that share a prefix are neighbours.
        folders.sort_unstable();
        for chunk in regex_path_chunks(folders) {
            pattern.clear();
            pattern.push_str("^(");
            push_factored_paths(&mut pattern, chunk);
            pattern.push(')');
            let anchored = pattern.len();
            pattern.push_str("(/.*)?$");
            out.push_str("(allow file-read* ");
            push_regex_filter(out, &pattern);
            regex_bytes += pattern.len();
            out.push_str(")\n(deny file-read* ");
            pattern.truncate(anchored);
            pattern.push_str("/(");
            pattern.push_str(&shape);
            pattern.push_str(")$");
            push_regex_filter(out, &pattern);
            regex_bytes += pattern.len();
            out.push_str(")\n");
        }
        excluded.sort_unstable();
        excluded.dedup();
        for chunk in regex_path_chunks(excluded) {
            pattern.clear();
            pattern.push_str("^(");
            push_factored_paths(&mut pattern, chunk);
            pattern.push_str(")(/.*)?$");
            out.push_str("(deny file-read* ");
            push_regex_filter(out, &pattern);
            regex_bytes += pattern.len();
            out.push_str(")\n");
        }
        for rule in spanning.iter() {
            out.push_str("(deny file-read* ");
            push_regex_filter(out, rule);
            regex_bytes += rule.len();
            out.push_str(")\n");
        }
    }
    out.push('\n');
    regex_bytes
}

/// A regex for what the folder spelled `text` at `folder` withholds by a
/// name its own path begins, judged from its ancestor `names_checked_below`
/// as the walk judges it: a catalog path of two or more parts whose first
/// parts end the folder's path (`gcloud` inside a granted `.config`). The
/// withheld shape is matched below the folder alone, so these get a rule
/// of their own; `None` when there are none.
fn spanning_withheld_rule(text: &str, folder: &Path, names_checked_below: &Path) -> Option<String> {
    let own: Vec<&std::ffi::OsStr> = folder
        .strip_prefix(names_checked_below)
        .ok()?
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    let rest_of = |catalog_path: &'static str| {
        let parts: Vec<&str> = catalog_path.split('/').collect();
        (0..own.len()).find_map(|start| {
            let tail = &own[start..];
            let starts_inside = parts.len() > tail.len()
                && tail
                    .iter()
                    .zip(&parts)
                    .all(|(name, part)| folded(name).eq_ignore_ascii_case(part.as_bytes()));
            starts_inside.then(|| parts[tail.len()..].join("/"))
        })
    };
    let directories: Vec<String> = SECRET_SUBPATH_DIRS
        .iter()
        .filter_map(|path| rest_of(path))
        .collect();
    let files: Vec<String> = SECRET_LITERAL_PATHS
        .iter()
        .filter(|path| path.contains('/'))
        .filter_map(|path| rest_of(path))
        .collect();
    if directories.is_empty() && files.is_empty() {
        return None;
    }
    let mut rule = String::from("^");
    push_regex_escaped_str(&mut rule, text);
    rule.push_str("/(");
    if !directories.is_empty() {
        rule.push('(');
        push_folded_alternatives(
            &mut rule,
            directories
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .iter(),
        );
        rule.push_str(")(/.*)?");
    }
    if !files.is_empty() {
        if !directories.is_empty() {
            rule.push('|');
        }
        rule.push('(');
        push_folded_alternatives(
            &mut rule,
            files.iter().map(String::as_str).collect::<Vec<_>>().iter(),
        );
        rule.push(')');
    }
    rule.push_str(")$");
    Some(rule)
}

/// How many bytes of regex the workspace and dependency read rules of one
/// profile may hold before no profile with them applies. Each regex rule,
/// cut to [`REGEX_PATH_BUDGET`], compiles as an object of its own, so none
/// comes near the kernel's 64 KB limit on one (a `subpath` rule apiece
/// shares one, which some 1,500 store packages fill). What bounds a profile
/// of them is its whole compiled size: measured with `sandbox-exec` on
/// macOS 27, it takes about 250 to 270 KB of dependency regexes (3,000 to
/// 5,300 store packages, as their names vary) and about 200 KB of workspace
/// regexes. So the estimate widens only past this, and the backend tries
/// any long profile before use ([`crate::macos`]).
const READ_RULES_LIMIT: usize = 300 * 1024;

/// The bytes a dependency rule adds around its factored paths
/// ([`push_dependency_patterns`]).
const DEPENDENCY_PATTERN_FRAME: usize = "^()(/.*)?$".len();

/// Allows the spec's dependency folders, each exactly by regex rules that
/// spell the prefixes they share once and compile in time linear in their
/// length (a `subpath` rule apiece compiles in quadratic time), except those
/// inside the package roots `widening` grants whole: past what one profile
/// holds, the folders inside a store package root the spec names
/// ([`SandboxSpec::dependency_package_roots`]) are granted by that root,
/// which the log says. Nothing else is ever widened. `budget` is
/// [`READ_RULES_LIMIT`] less what the workspace rules took.
fn render_dependency_reads(
    out: &mut String,
    spec: &SandboxSpec,
    budget: usize,
    widening: DependencyWidening,
) -> Result<DependencyReads, SandboxError> {
    if spec.dependency_read_dirs.is_empty() {
        return Ok(DependencyReads::default());
    }
    let canonical = spec
        .dependency_read_dirs
        .iter()
        .map(|path| canonicalize_or_passthrough(path, "dependency read directory"))
        .collect::<Result<Vec<_>, _>>()?;
    let mut paths = Vec::with_capacity(canonical.len());
    for path in &canonical {
        let text = path
            .to_str()
            .ok_or_else(|| SandboxError::ProfileRenderFailed {
                reason: format!(
                    "dependency read directory is not valid UTF-8: {}",
                    path.display()
                ),
            })?;
        check_sbpl_spellable(text, "dependency read directory")?;
        // A folder spelled with a trailing slash matches as one without.
        paths.push(text.trim_end_matches('/'));
    }
    // The filesystem root holds every other folder, so it is their rule.
    if paths.contains(&"") {
        out.push_str("(allow file-read* (subpath \"/\"))\n");
        return Ok(DependencyReads::default());
    }
    // Sorted by bytes, the paths that share a prefix are neighbours.
    paths.sort_unstable();
    paths.dedup();

    let roots = spec
        .dependency_package_roots
        .iter()
        .map(|root| canonicalize_or_passthrough(root, "dependency package root"))
        .collect::<Result<Vec<_>, _>>()?;
    let mut held: Vec<Vec<&str>> = vec![Vec::new(); roots.len()];
    let mut elsewhere = Vec::new();
    for &path in &paths {
        // A folder that is a root itself is granted exactly, as it is.
        match roots
            .iter()
            .position(|root| Path::new(path).starts_with(root) && Path::new(path) != root)
        {
            Some(index) => held[index].push(path),
            None => elsewhere.push(path),
        }
    }
    // The roots that hold folders, those whose rules take the most first.
    let mut ranked: Vec<(usize, usize)> = held
        .iter()
        .enumerate()
        .filter(|(_, held)| !held.is_empty())
        .map(|(index, held)| (index, dependency_regex_bytes(held)))
        .collect();
    ranked.sort_by_key(|&(_, bytes)| std::cmp::Reverse(bytes));
    let widenable = ranked.len();
    let widened = match widening {
        DependencyWidening::Roots(count) => count.min(widenable),
        DependencyWidening::Estimated => {
            let total: usize = dependency_regex_bytes(&paths);
            let mut freed = 0;
            let mut count = 0;
            while total - freed > budget && count < widenable {
                freed += ranked[count].1;
                count += 1;
            }
            count
        }
    };
    if widened == 0 {
        push_dependency_patterns(out, &regex_path_chunks(&paths));
        return Ok(DependencyReads {
            widened: Vec::new(),
            widenable,
        });
    }

    let mut exact = elsewhere;
    for &(index, _) in &ranked[widened..] {
        exact.extend_from_slice(&held[index]);
    }
    exact.sort_unstable();
    let mut granted = Vec::with_capacity(widened);
    for &(index, _) in &ranked[..widened] {
        let root = &roots[index];
        out.push_str("(allow file-read*\n");
        push_subpath_rule(out, &quoted_path(root, "dependency package root")?);
        out.push_str(")\n");
        granted.push((root.clone(), held[index].len()));
    }
    push_dependency_patterns(out, &regex_path_chunks(&exact));
    Ok(DependencyReads {
        widened: granted,
        widenable,
    })
}

/// The regex bytes [`push_dependency_patterns`] writes for `paths`, sorted.
pub(crate) fn dependency_regex_bytes(paths: &[&str]) -> usize {
    regex_path_chunks(paths)
        .iter()
        .map(|chunk| factored_len(chunk) + DEPENDENCY_PATTERN_FRAME)
        .sum()
}

/// One `(allow file-read* (regex …))` rule per chunk, matching each path of
/// the chunk and everything inside it, as `subpath` does.
fn push_dependency_patterns(out: &mut String, chunks: &[&[&str]]) {
    let mut pattern = String::with_capacity(REGEX_PATH_BUDGET + DEPENDENCY_PATTERN_FRAME);
    for chunk in chunks {
        pattern.clear();
        pattern.push_str("^(");
        push_factored_paths(&mut pattern, chunk);
        pattern.push_str(")(/.*)?$");
        out.push_str("(allow file-read* ");
        push_regex_filter(out, &pattern);
        out.push_str(")\n");
    }
}

/// `path` as text the profile can hold, or `None`.
fn spelled_path(path: &Path) -> Option<&str> {
    path.to_str()
        .filter(|text| scheme_quote_strict(text, "workspace path").is_ok())
}

/// About how many bytes of paths, in their factored form
/// ([`push_factored_paths`]), one regex of the workspace rules holds. The
/// kernel refuses a single regex a few times larger; how much a whole
/// profile of them holds is [`READ_RULES_LIMIT`].
const REGEX_PATH_BUDGET: usize = 8 * 1024;

/// How deep [`push_factored_paths`] nests its groups. The kernel's regex
/// compiler crashes once it holds 32 operators pending: each group holds
/// two, one opened after a `|` and a character three, as the groups of a
/// ladder of names (`a`, `ba`, `bba`, …) factored without a limit are. At
/// this depth the rules peak at 19, one more for an alternative after a
/// `|`; what is left of the tree is spelled whole, or factored again as an
/// alternative of its own.
const FACTORED_DEPTH: usize = 5;

/// `paths`, sorted by bytes, cut into runs whose factored form
/// ([`push_factored_paths`]) fits in [`REGEX_PATH_BUDGET`]; a path longer
/// than that alone makes a run. Each run is as long as fits: its end is
/// found by doubling, then halving, the paths it takes, each try measured
/// as it would be written ([`factored_len`]), so the work is the total
/// length of the paths times a logarithm of their count.
fn regex_path_chunks<'p, 'a>(paths: &'p [&'a str]) -> Vec<&'p [&'a str]> {
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < paths.len() {
        let end = regex_path_chunk_end(paths, start);
        chunks.push(&paths[start..end]);
        start = end;
    }
    chunks
}

/// Where the run of [`regex_path_chunks`] that starts at `start` ends.
fn regex_path_chunk_end(paths: &[&str], start: usize) -> usize {
    let fits = |run: &[&str]| run.len() == 1 || factored_len(run) <= REGEX_PATH_BUDGET;
    // `paths[start..fitting]` fits; `paths[start..too_many]` doesn't.
    let mut fitting = start + 1;
    let mut too_many = None;
    let mut step = 1;
    while fitting < paths.len() {
        let end = (fitting + step).min(paths.len());
        if fits(&paths[start..end]) {
            fitting = end;
            step *= 2;
        } else {
            too_many = Some(end);
            break;
        }
    }
    if let Some(mut too_many) = too_many {
        while too_many - fitting > 1 {
            let middle = fitting + (too_many - fitting) / 2;
            if fits(&paths[start..middle]) {
                fitting = middle;
            } else {
                too_many = middle;
            }
        }
    }
    fitting
}

/// The length of the prefix `a` and `b` share, ending at a character.
fn shared_prefix_len(a: &str, b: &str) -> usize {
    let mut length = a
        .bytes()
        .zip(b.bytes())
        .take_while(|(left, right)| left == right)
        .count();
    while !a.is_char_boundary(length) {
        length -= 1;
    }
    length
}

/// `paths`, sorted by bytes and distinct, as a regex that matches each of
/// them and nothing else, a prefix several share spelled once, its groups
/// nested at most [`FACTORED_DEPTH`] deep. Where that depth is reached, a
/// part of the tree whose paths still share a prefix becomes an
/// alternative of its own after the others, its whole prefix spelled once
/// and factored from the top again, whenever that is shorter than spelling
/// each of its paths whole there: folders under one long stem then spell
/// the stem once, not once each.
fn push_factored_paths(out: &mut String, paths: &[&str]) {
    push_factored_paths_capped(out, paths, FACTORED_DEPTH);
}

fn push_factored_paths_capped(out: &mut String, paths: &[&str], cap: usize) {
    let mut writer = FactorWriter {
        out,
        roots: Vec::new(),
        cap,
    };
    factor_node(&mut writer, paths, 0, cap);
    while let Some((root, offset)) = writer.roots.pop() {
        writer.out.push('|');
        push_regex_escaped_str(writer.out, &root[0][..offset]);
        factor_node(&mut writer, root, offset, cap);
    }
}

/// The length [`push_factored_paths`] writes for `paths`.
fn factored_len(paths: &[&str]) -> usize {
    root_factored_len(paths, 0, FACTORED_DEPTH)
}

/// The length of `paths`, alike up to `offset`, written as an alternative
/// of their own: their prefix spelled whole, then factored from the top.
fn root_factored_len(paths: &[&str], offset: usize, cap: usize) -> usize {
    let mut measure = FactorMeasure {
        length: regex_escaped_len(&paths[0][..offset]),
        cap,
    };
    factor_node(&mut measure, paths, offset, cap);
    measure.length
}

/// Where the factoring of workspace paths goes: written into a regex, or
/// measured. Both take the same steps, so the measure is what is written.
trait FactorSink<'p, 'a> {
    /// How deep the groups of an alternative nest.
    fn cap(&self) -> usize;
    fn escaped(&mut self, text: &str);
    fn mark(&mut self, mark: char);
    /// Takes `paths`, alike up to `offset`, as an alternative of their own,
    /// `length` long with its separator.
    fn alternative(&mut self, paths: &'p [&'a str], offset: usize, length: usize);
}

struct FactorWriter<'o, 'p, 'a> {
    out: &'o mut String,
    roots: Vec<(&'p [&'a str], usize)>,
    cap: usize,
}

impl<'p, 'a> FactorSink<'p, 'a> for FactorWriter<'_, 'p, 'a> {
    fn cap(&self) -> usize {
        self.cap
    }

    fn escaped(&mut self, text: &str) {
        push_regex_escaped_str(self.out, text);
    }

    fn mark(&mut self, mark: char) {
        self.out.push(mark);
    }

    fn alternative(&mut self, paths: &'p [&'a str], offset: usize, _length: usize) {
        self.roots.push((paths, offset));
    }
}

struct FactorMeasure {
    length: usize,
    cap: usize,
}

impl<'p, 'a> FactorSink<'p, 'a> for FactorMeasure {
    fn cap(&self) -> usize {
        self.cap
    }

    fn escaped(&mut self, text: &str) {
        self.length += regex_escaped_len(text);
    }

    fn mark(&mut self, _mark: char) {
        self.length += 1;
    }

    fn alternative(&mut self, _paths: &'p [&'a str], _offset: usize, length: usize) {
        self.length += length;
    }
}

/// The paths the regex for `paths`, all alike up to `offset`, factors at
/// this level: the end of the prefix they share past `offset`, whether one
/// of them ends there, and the others. Of distinct sorted paths at most one
/// ends there, and it sorts first; the prefix all share is the one the
/// first and last share.
fn factoring_step<'p, 'a>(
    paths: &'p [&'a str],
    offset: usize,
) -> Option<(usize, bool, &'p [&'a str])> {
    let (first, last) = (paths.first()?, paths.last()?);
    let shared = offset + shared_prefix_len(&first[offset..], &last[offset..]);
    let ends_here = first.len() == shared;
    Some((shared, ends_here, &paths[usize::from(ends_here)..]))
}

/// `rests`, alike up to `shared`, in runs that go on alike past it.
fn branches<'p, 'a>(
    rests: &'p [&'a str],
    shared: usize,
) -> std::slice::ChunkBy<'p, &'a str, impl FnMut(&&'a str, &&'a str) -> bool> {
    rests.chunk_by(move |a, b| a[shared..].chars().next() == b[shared..].chars().next())
}

/// Factors `paths`, alike up to `offset`, into `sink` with groups at most
/// `depth` deep.
fn factor_node<'p, 'a>(
    sink: &mut impl FactorSink<'p, 'a>,
    paths: &'p [&'a str],
    offset: usize,
    depth: usize,
) {
    let Some((shared, ends_here, rests)) = factoring_step(paths, offset) else {
        return;
    };
    sink.escaped(&paths[0][offset..shared]);
    if rests.is_empty() {
        return;
    }
    if depth > 1 {
        sink.mark('(');
        for (index, branch) in branches(rests, shared).enumerate() {
            if index > 0 {
                sink.mark('|');
            }
            factor_node(sink, branch, shared, depth - 1);
        }
        sink.mark(')');
        if ends_here {
            sink.mark('?');
        }
        return;
    }
    // The last group: each branch either spells its paths whole in it or,
    // when that is longer, becomes an alternative of its own.
    let whole = |paths: &[&str]| {
        paths.len() - 1
            + paths
                .iter()
                .map(|path| regex_escaped_len(&path[shared..]))
                .sum::<usize>()
    };
    let cap = sink.cap();
    let alone = |paths: &'p [&'a str]| Alternative {
        paths,
        length: 1 + root_factored_len(paths, shared, cap),
    };
    let mut choices: Vec<LastGroupChoice<'p, 'a>> = branches(rests, shared)
        .map(|branch| match (branch.len() > 1).then(|| alone(branch)) {
            Some(taken) if taken.length < whole(branch) => LastGroupChoice {
                kept: &branch[..0],
                taken: Some(taken),
            },
            _ => LastGroupChoice {
                kept: branch,
                taken: None,
            },
        })
        .collect();
    // A prefix that isn't a path keeps a path in its group, so that it never
    // matches alone: the first of one branch, the rest of which is taken
    // out, whichever costs least.
    if !ends_here && choices.iter().all(|choice| choice.kept.is_empty()) {
        let (index, kept, rest) = choices
            .iter()
            .enumerate()
            .filter_map(|(index, choice)| {
                let taken = choice.taken?;
                let rest = alone(&taken.paths[1..]);
                let kept = &taken.paths[..1];
                let extra = (whole(kept) + rest.length) as isize - taken.length as isize;
                Some((extra, index, kept, rest))
            })
            .min_by_key(|(extra, ..)| *extra)
            .map(|(_, index, kept, rest)| (index, kept, rest))
            .expect("a prefix that isn't a path has a branch");
        choices[index] = LastGroupChoice {
            kept,
            taken: Some(rest),
        };
    }
    if choices.iter().any(|choice| !choice.kept.is_empty()) {
        sink.mark('(');
        let mut first = true;
        for path in choices.iter().flat_map(|choice| choice.kept) {
            if !first {
                sink.mark('|');
            }
            first = false;
            sink.escaped(&path[shared..]);
        }
        sink.mark(')');
        if ends_here {
            sink.mark('?');
        }
    }
    for taken in choices.into_iter().filter_map(|choice| choice.taken) {
        sink.alternative(taken.paths, shared, taken.length);
    }
}

/// Paths taken out of the last group as an alternative of their own, and
/// its length with its separator.
#[derive(Clone, Copy)]
struct Alternative<'p, 'a> {
    paths: &'p [&'a str],
    length: usize,
}

/// What a branch of the last group spells in it, and what is taken out.
struct LastGroupChoice<'p, 'a> {
    kept: &'p [&'a str],
    taken: Option<Alternative<'p, 'a>>,
}

fn push_regex_escaped_str(out: &mut String, text: &str) {
    for character in text.chars() {
        push_regex_escaped(out, character);
    }
}

fn regex_escaped_len(text: &str) -> usize {
    text.len()
        + text
            .chars()
            .filter(|character| is_regex_meta(*character))
            .count()
}

/// Pushes a `regex` filter for `pattern`. An SBPL string holds at most 1023
/// bytes, so the pattern is put together from shorter strings.
fn push_regex_filter(out: &mut String, pattern: &str) {
    const MAX_PIECE: usize = 1000;
    out.push_str("(regex (string-append \"");
    let mut length = 0;
    for character in pattern.chars() {
        let escaped = matches!(character, '"' | '\\');
        let width = character.len_utf8() + usize::from(escaped);
        if length + width > MAX_PIECE {
            out.push_str("\" \"");
            length = 0;
        }
        if escaped {
            out.push('\\');
        }
        out.push(character);
        length += width;
    }
    out.push_str("\"))");
}

/// What a workspace folder withholds, as a regex matched against a path
/// below the folder: a name of the secret catalog, a file with one of its
/// extensions, one of its directories, `.git`, LPM's project state or an
/// unambiguous build cache, with everything inside those, reached without
/// passing through a `node_modules` directory, whose installed packages
/// are their own (LPM's compatibility islands below `node_modules/.lpm`
/// among them); or an ambiguous build cache at the folder's top.
fn withheld_shape() -> String {
    let mut shape = String::with_capacity(2560);
    shape.push('(');
    push_not_node_modules(&mut shape);
    shape.push_str("/)*((");
    push_folded_alternatives(&mut shape, SECRET_LITERAL_PATHS);
    shape.push_str(")|[^/]*(");
    push_folded_alternatives(&mut shape, SECRET_FILE_EXTENSIONS);
    shape.push_str(")|(");
    push_folded_alternatives(
        &mut shape,
        SECRET_SUBPATH_DIRS
            .iter()
            .chain(STATE_NAMES)
            .chain(BUILD_CACHE_NAMES),
    );
    shape.push_str(")(/.*)?)|(");
    push_folded_alternatives(&mut shape, TOP_LEVEL_BUILD_CACHE_NAMES);
    shape.push_str(")(/.*)?");
    shape
}

/// A path component other than `node_modules`, as a regex: one that turns
/// away from that name at some character, stops short of its end, or runs
/// past it.
fn push_not_node_modules(out: &mut String) {
    const NAME: &str = "node_modules";
    out.push('(');
    for (index, character) in NAME.char_indices() {
        if index > 0 {
            out.push('|');
        }
        out.push_str(&NAME[..index]);
        // A component can't be empty, but it can be a start of the name.
        out.push_str(if index > 0 { "([^" } else { "[^" });
        out.push(character);
        out.push_str("/][^/]*");
        if index > 0 {
            out.push_str(")?");
        }
    }
    out.push('|');
    out.push_str(NAME);
    out.push_str("[^/]+)");
}

/// `names` as regex alternatives that match each as a folding volume
/// resolves it: every ASCII letter in either case, and `k` and `s` also as
/// the Kelvin sign and the long s, which fold to them.
fn push_folded_alternatives<'a>(out: &mut String, names: impl IntoIterator<Item = &'a &'a str>) {
    for (index, name) in names.into_iter().enumerate() {
        if index > 0 {
            out.push('|');
        }
        for character in name.chars() {
            match character.to_ascii_lowercase() {
                'k' => out.push_str("(k|K|\u{212A})"),
                's' => out.push_str("(s|S|\u{17F})"),
                letter if letter.is_ascii_lowercase() => {
                    out.push('[');
                    out.push(letter);
                    out.push(letter.to_ascii_uppercase());
                    out.push(']');
                }
                other => push_regex_escaped(out, other),
            }
        }
    }
}

/// Emit the `(deny file-read* ...)` block for well-known secret
/// conventions. Driven by the shared catalog in
/// [`crate::secret_paths`]; all entries are rendered project-rooted
/// at the canonicalized `project_dir` so the rule matches the form
/// the kernel sees at enforcement time.
///
/// The regex suffix family is derived from
/// [`SECRET_FILE_EXTENSIONS`] at render time: each extension
/// (`.pem`, `.tfvars.json`, …) becomes an SBPL regex
/// `^<escaped-project-dir>/.*<escaped-extension>$` anchored at the
/// project root and the file-name end. Driving both backends off
/// the same extension list (vs. one regex list + one suffix list)
/// guarantees `seatbelt::render_secret_denies` and
/// `linux_secret_overlay::enumerate_project_secrets` cover
/// identical file sets.
///
/// Path-existence is intentionally NOT checked — Seatbelt rules
/// match on path shape, not on whether the file is currently
/// present. A `.env` that the lifecycle script later creates
/// (writing to a writable parent) and then re-reads is still
/// denied because the path matches the literal rule.
fn render_secret_denies(out: &mut String, canon_project_dir: &Path) -> Result<(), SandboxError> {
    let project_str =
        canon_project_dir
            .to_str()
            .ok_or_else(|| SandboxError::ProfileRenderFailed {
                reason: format!(
                    "canon_project_dir is not valid UTF-8: {}",
                    canon_project_dir.display()
                ),
            })?;
    check_sbpl_spellable(project_str, "secret_deny_literal")?;
    let needs_sep = !project_str.ends_with('/');
    let sep = if needs_sep { "/" } else { "" };
    let project_re_escaped = regex_escape_literal_path(project_str.trim_end_matches('/'));

    out.push_str("(deny file-read*\n");
    for rel in SECRET_LITERAL_PATHS {
        let full = format!("{project_str}{sep}{rel}");
        let quoted = scheme_quote_strict(&full, "secret_deny_literal")?;
        push_filter_rule(out, "literal", &quoted);
    }
    for rel in SECRET_SUBPATH_DIRS {
        let full = format!("{project_str}{sep}{rel}");
        let quoted = scheme_quote_strict(&full, "secret_deny_subpath")?;
        push_filter_rule(out, "subpath", &quoted);
    }
    for ext in SECRET_FILE_EXTENSIONS {
        let mut pattern = String::with_capacity(project_re_escaped.len() + ext.len() + 12);
        pattern.push('^');
        pattern.push_str(&project_re_escaped);
        pattern.push_str("/.*");
        for ch in ext.chars() {
            if ch == '.' {
                pattern.push_str(r"\.");
            } else {
                pattern.push(ch);
            }
        }
        pattern.push('$');
        out.push_str("  ");
        push_regex_filter(out, &pattern);
        out.push('\n');
    }
    out.push_str(")\n");
    Ok(())
}

fn partition_source_dirs_for_secret_denies(
    canon_source_dirs: &[PathBuf],
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut by_parent: std::collections::BTreeMap<PathBuf, Vec<PathBuf>> =
        std::collections::BTreeMap::new();
    let mut singles = Vec::new();
    for path in canon_source_dirs {
        if let Some(parent) = path.parent()
            && parent.parent().is_some()
        {
            by_parent
                .entry(parent.to_path_buf())
                .or_default()
                .push(path.clone());
        } else {
            singles.push(path.clone());
        }
    }
    let mut sibling_parents = Vec::new();
    for (parent, mut members) in by_parent {
        if members.len() >= 2 {
            sibling_parents.push(parent);
        } else {
            singles.append(&mut members);
        }
    }
    singles.sort();
    singles.dedup();
    sibling_parents.sort();
    sibling_parents.dedup();
    (singles, sibling_parents)
}

fn render_sibling_parent_secret_denies(
    out: &mut String,
    parent_root: &Path,
) -> Result<(), SandboxError> {
    let root_str = parent_root
        .to_str()
        .ok_or_else(|| SandboxError::ProfileRenderFailed {
            reason: format!("parent_root is not valid UTF-8: {}", parent_root.display()),
        })?;
    check_sbpl_spellable(root_str, "sibling_parent_secret_deny")?;
    let trimmed_root = root_str.trim_end_matches('/');
    let root_re = regex_escape_literal_path(trimmed_root);
    let mut not_nm = String::with_capacity(280);
    push_not_node_modules(&mut not_nm);

    out.push_str("(deny file-read*\n");
    if !SECRET_LITERAL_PATHS.is_empty() {
        let mut pattern = format!("^{root_re}/{not_nm}/(");
        for (idx, rel) in SECRET_LITERAL_PATHS.iter().enumerate() {
            if idx > 0 {
                pattern.push('|');
            }
            pattern.push_str(&regex_escape_literal_path(rel));
        }
        pattern.push_str(")$");
        out.push_str("  ");
        push_regex_filter(out, &pattern);
        out.push('\n');
    }
    if !SECRET_SUBPATH_DIRS.is_empty() {
        let mut pattern = format!("^{root_re}/{not_nm}/(");
        for (idx, rel) in SECRET_SUBPATH_DIRS.iter().enumerate() {
            if idx > 0 {
                pattern.push('|');
            }
            pattern.push_str(&regex_escape_literal_path(rel));
        }
        pattern.push_str(")(/|$)");
        out.push_str("  ");
        push_regex_filter(out, &pattern);
        out.push('\n');
    }
    if !SECRET_FILE_EXTENSIONS.is_empty() {
        let mut pattern = format!("^{root_re}/{not_nm}/({not_nm}/)*[^/]*(");
        for (idx, ext) in SECRET_FILE_EXTENSIONS.iter().enumerate() {
            if idx > 0 {
                pattern.push('|');
            }
            for ch in ext.chars() {
                if ch == '.' {
                    pattern.push_str(r"\.");
                } else {
                    pattern.push(ch);
                }
            }
        }
        pattern.push_str(")$");
        out.push_str("  ");
        push_regex_filter(out, &pattern);
        out.push('\n');
    }
    out.push_str(")\n");
    Ok(())
}

/// Emit a `(allow file-read* (literal ...))` override block for each
/// entry in [`SandboxSpec::secret_read_allow`]. SBPL last-match-wins
/// means these allows override the deny block immediately above for
/// the named files, without disabling the whole secret-deny list.
///
/// No-op when the allow list is empty (no block emitted). The
/// The loader is responsible for validating that each entry
/// is an absolute project-rooted path and rejecting traversal /
/// out-of-project entries — this renderer just emits whatever it
/// receives.
fn render_secret_read_allow_overrides(
    out: &mut String,
    allow_list: &[PathBuf],
) -> Result<(), SandboxError> {
    if allow_list.is_empty() {
        return Ok(());
    }
    out.push_str("(allow file-read*\n");
    for p in allow_list {
        let q = quoted_path(p, "secret_read_allow_override")?;
        push_filter_rule(out, "literal", &q);
    }
    out.push_str(")\n");
    Ok(())
}

/// `.keychain` or `.keychain-db` in any case, as a case-insensitive volume
/// opens it.
const KEYCHAIN_FILE_SUFFIX: &str = r"\.[kK][eE][yY][cC][hH][aA][iI][nN](-[dD][bB])?";

/// Escape regex metacharacters in a literal path string so the path
/// can be safely interpolated into a regex source. Used to anchor
/// the per-suffix rules at the canonicalized project_dir prefix
/// without the path's `.`, `(`, etc. being interpreted as regex
/// metas. Unix paths rarely contain these, but project_dirs under
/// `/private/var/folders/<uuid>/...` on macOS do (parens are
/// possible, dots are common).
fn regex_escape_literal_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    for c in path.chars() {
        push_regex_escaped(&mut out, c);
    }
    out
}

#[inline]
fn push_regex_escaped(out: &mut String, c: char) {
    if is_regex_meta(c) {
        out.push('\\');
    }
    out.push(c);
}

#[inline]
fn is_regex_meta(c: char) -> bool {
    matches!(
        c,
        '.' | '(' | ')' | '[' | ']' | '{' | '}' | '+' | '*' | '?' | '|' | '^' | '$' | '\\'
    )
}

/// Escape a path into a quoted Seatbelt string literal. Handles
/// embedded `"` and `\` per the Scheme-like profile syntax
/// `sandbox-exec` parses.
///
/// Returns `"..."` (quotes included) so callers can interpolate the
/// result directly into `(subpath ...)` / `(literal ...)` forms.
fn quoted_path(p: &Path, field: &str) -> Result<String, SandboxError> {
    let s = p
        .to_str()
        .ok_or_else(|| SandboxError::ProfileRenderFailed {
            reason: format!("{field} is not valid UTF-8: {}", p.display()),
        })?;
    scheme_quote_strict(s, field)
}

/// Resolve `path` through symlinks + relative components so the
/// rendered Seatbelt rule matches the form the kernel uses at
/// enforcement time. macOS symlinks `/var` -> `/private/var` and
/// `/tmp` -> `/private/tmp`; rules spelled in the short form do
/// NOT match enforcement-time requests against the long form.
///
/// Behavior:
/// - **Success**: return the canonical path.
/// - **NotFound** (the path doesn't exist on the host — synthetic
///   test spec, or `extra_write_dirs` entry the script will create
///   on first run): passthrough the input unchanged. The kernel's
///   own symlink resolution still applies at enforcement time, so
///   paths with no symlinks in their component chain still match.
///   Paths that *do* traverse a symlink but don't exist lose
///   symlink resolution — that surfaces as a runtime denial the
///   first time a script touches the path, which is the correct
///   "user-visible failure" shape for a misconfigured spec.
/// - **Any other I/O error** (EIO from a flaky NFS mount, EACCES
///   on a parent component, ELOOP, etc.): fail loud as
///   `ProfileRenderFailed`. The earlier `unwrap_or_else(|_| ...)`
///   silently treated these as passthrough, which produced a rule
///   spelled `/var/folders/...` while the kernel enforced against
///   `/private/var/folders/...` — a hidden-state contract break
///   that manifests as legitimate operations being denied.
fn canonicalize_or_passthrough(path: &Path, field: &str) -> Result<PathBuf, SandboxError> {
    match std::fs::canonicalize(path) {
        Ok(p) => Ok(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(path.to_path_buf()),
        Err(e) => Err(SandboxError::ProfileRenderFailed {
            reason: format!(
                "canonicalize {field} ({}) failed: {e} (kind: {:?}) — likely a \
                 transient I/O error (NFS mount glitch, EACCES on a parent, \
                 symlink loop). Refusing to render a profile with an \
                 un-resolved base path; that would silently mis-match \
                 enforcement-time symlink resolution on macOS.",
                path.display(),
                e.kind()
            ),
        }),
    }
}

/// Escape `s` into a quoted SBPL string literal in one pass,
/// failing on any input character that would perturb the SBPL
/// parser before the SBPL escape rules can contain it.
///
/// **Rejected characters (returns `ProfileRenderFailed`):**
/// - C0 controls (`0x00..=0x1F`) including LF, CR, TAB, NUL
/// - DEL (`0x7F`)
/// - C1 controls (`0x80..=0x9F`)
///
/// POSIX disallows NUL in pathnames outright; the other control
/// bytes are *technically permitted* by the filesystem but never
/// appear in legitimate path content, and any one of them in a
/// `sandboxWriteDirs[i]` entry is a strong injection signal. LF
/// in particular was the documented Seatbelt-injection vector —
/// even with `"` and `\` already escaped, a literal newline could
/// terminate the rendered string in parsers that treat LF as a
/// token boundary. We refuse the whole control range uniformly so
/// callers can't bypass via a CR/TAB/NUL variant.
///
/// **Passed through unchanged:** regular punctuation that some
/// sources flag as Scheme-meta (`(`, `)`, `;`, `` ` ``, `'`) — per
/// the SBPL grammar these are valid data inside a `"..."` string
/// literal, and rejecting them would refuse legitimate macOS paths
/// (e.g. `/Users/<n>/work (proj)/`).
///
/// **Escaped:** `"` becomes `\"` and `\` becomes `\\` per the
/// Scheme-like SBPL string literal syntax.
///
/// The error surfaces with a hex code-point hint (`U+XXXX`) so the
/// offending byte itself never reaches log output, and names the
/// field so the caller knows which path was rejected.
fn scheme_quote_strict(s: &str, field: &str) -> Result<String, SandboxError> {
    // Apple SBPL string literals are capped at 1023 bytes; split longer
    // escaped strings with `(string-append ...)` on UTF-8 char boundaries.
    const MAX_PIECE: usize = 1000;
    check_sbpl_spellable(s, field)?;
    let escaped_len: usize = s
        .chars()
        .map(|c| c.len_utf8() + usize::from(matches!(c, '"' | '\\')))
        .sum();
    if escaped_len <= MAX_PIECE {
        let mut out = String::with_capacity(escaped_len + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                _ => out.push(c),
            }
        }
        out.push('"');
        return Ok(out);
    }

    let mut out = String::with_capacity(escaped_len + 32);
    out.push_str("(string-append \"");
    let mut piece_len = 0usize;
    for c in s.chars() {
        let escaped = matches!(c, '"' | '\\');
        let width = c.len_utf8() + usize::from(escaped);
        if piece_len + width > MAX_PIECE {
            out.push_str("\" \"");
            piece_len = 0;
        }
        if escaped {
            out.push('\\');
        }
        out.push(c);
        piece_len += width;
    }
    out.push_str("\")");
    Ok(out)
}

/// Refuses text with a control character, which could perturb SBPL string
/// parsing; what [`scheme_quote_strict`] checks, without quoting.
fn check_sbpl_spellable(s: &str, field: &str) -> Result<(), SandboxError> {
    for (idx, c) in s.char_indices() {
        let code = c as u32;
        if code <= 0x1F || code == 0x7F || (0x80..=0x9F).contains(&code) {
            return Err(SandboxError::ProfileRenderFailed {
                reason: format!(
                    "{field} contains a control character at byte {idx} \
                     (U+{code:04X}); paths with embedded control bytes \
                     are refused at profile render time because they \
                     can perturb SBPL string parsing",
                ),
            });
        }
    }
    Ok(())
}

/// [`render_logonly_profile_with_toolchain`] with no build-cache isolation
/// or Apple developer directory.
#[cfg(test)]
pub(crate) fn render_logonly_profile(
    spec: &SandboxSpec,
    deny_outbound_network: bool,
) -> Result<String, SandboxError> {
    render_logonly_profile_with_toolchain(spec, deny_outbound_network, false, None)
}

/// Render the LogOnly-mode Seatbelt profile for the given
/// [`SandboxSpec`]. Permissive fallback + silent Enforce overrides.
///
/// # SBPL last-match-wins semantics
///
/// The profile opens with `(allow (with report) default)` — every
/// operation matches this. The Enforce allow blocks (`file-read*`,
/// `file-write*`, `network*`, `process*`, etc.) come AFTER, so for
/// operations they cover, the LATER rule wins — those are silent
/// allows, identical to Enforce mode. Operations NOT covered by the
/// Enforce rules fall through to the opening `(allow (with report)
/// default)` and are reported to the unified log while still being
/// permitted.
///
/// This is the pattern Apple's own internal profiles
/// (`com.apple.ClassroomKit.ClassroomMCXService.sb`,
/// `DiagnosticsKit.XPCTestService.sb`, etc.) use as the developer-
/// tuning observe-only idiom.
///
/// # User-facing contract
///
/// A clean run under `--sandbox-log` is NOT a safety signal. Every
/// access that would have been denied in [`render_profile_with_toolchain`] is
/// merely logged here — the script runs with full host access for
/// any path outside the Enforce allow list. The CLI surface
/// (banner + help text) makes this explicit.
///
/// # Viewing the logs
///
/// Reports reach the unified log as they happen, but macOS may not keep
/// them, so `log show` can come back empty. Users watch them with
/// [`crate::MACOS_SANDBOX_REPORT_STREAM`], from an administrator account,
/// while the scripts run.
///
/// It takes the build-cache isolation and Apple developer directory the
/// enforced profile would have, so diagnostic runs build as enforced ones do.
pub(crate) fn render_logonly_profile_with_toolchain(
    spec: &SandboxSpec,
    deny_outbound_network: bool,
    build_cache_isolation: bool,
    apple_developer: Option<AppleDeveloper<'_>>,
) -> Result<String, SandboxError> {
    // Build the Enforce profile body first — these are the rules
    // that should remain SILENT under LogOnly.
    let enforce_body = render_profile_with_toolchain(
        spec,
        deny_outbound_network,
        build_cache_isolation,
        apple_developer,
    )?;
    // The enforce profile starts with `(version 1)\n(deny default)\n`.
    // Strip those two lines: LogOnly replaces `(deny default)` with
    // the permissive `(allow (with report) default)` fallback.
    let body_after_deny = enforce_body
        .strip_prefix("(version 1)\n(deny default)\n")
        .ok_or_else(|| SandboxError::ProfileRenderFailed {
            reason: "render_profile output did not match expected header — \
                 LogOnly renderer relies on this invariant"
                .to_string(),
        })?;

    let mut out = String::with_capacity(enforce_body.len() + 64);
    out.push_str("(version 1)\n");
    // SBPL last-match-wins: this permissive+report rule is the
    // fallback. Every operation matches, every operation is logged.
    // Enforce rules that follow override to silent allows for their
    // covered paths.
    out.push_str("(allow (with report) default)\n");
    // The Unix-socket and network-service refusals are network
    // containment, not protections the log keeps, like the Keychain's: here
    // they report, as log-only does for every other network operation.
    push_with_reports(
        &mut out,
        body_after_deny,
        [
            (UNIX_SOCKET_REFUSAL, UNIX_SOCKET_REPORT),
            (NETWORK_SERVICE_REFUSAL, NETWORK_SERVICE_REPORT),
        ],
    );
    Ok(out)
}

/// Copies `body` into `out` in one pass, writing each refusal's report in
/// place of every occurrence of that refusal.
fn push_with_reports(out: &mut String, body: &str, swaps: [(&str, &str); 2]) {
    let mut rest = body;
    loop {
        let next = swaps
            .iter()
            .filter_map(|(refusal, report)| {
                rest.find(refusal).map(|at| (at, refusal.len(), *report))
            })
            .min_by_key(|(at, ..)| *at);
        let Some((at, len, report)) = next else { break };
        out.push_str(&rest[..at]);
        out.push_str(report);
        rest = &rest[at + len..];
    }
    out.push_str(rest);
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
            tmpdir: PathBuf::from("/var/folders/xx/T"),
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

    fn store_packages(count: usize) -> Vec<PathBuf> {
        (0..count)
            .map(|index| {
                PathBuf::from(format!(
                    "/lpm-store/v2/links/pkg-{index:05}@1.0.{index}+{index:016x}/node_modules/pkg-{index:05}"
                ))
            })
            .collect()
    }

    #[test]
    fn dependency_folders_are_allowed_by_regex_rules_that_spell_their_shared_prefix_once() {
        let mut spec = spec();
        spec.dependency_read_dirs = store_packages(3);

        let profile = render_profile(&spec, false).unwrap();

        assert_eq!(
            profile.matches("/lpm-store/v2/links/").count(),
            1,
            "{profile}"
        );
        assert!(profile.contains("(allow file-read* (regex"), "{profile}");
        assert!(!profile.contains("(subpath \"/lpm-store/v2/links/pkg-"));
    }

    fn widens(profile: &str) -> bool {
        profile.contains("(subpath \"/lpm-store/v2/links\")")
    }

    /// The fewest of [`store_packages`] whose rules pass `limit` bytes.
    pub(crate) fn store_packages_past(limit: usize) -> usize {
        let fits = |count: usize| {
            let paths = store_packages(count);
            let mut texts: Vec<&str> = paths.iter().map(|path| path.to_str().unwrap()).collect();
            texts.sort_unstable();
            dependency_regex_bytes(&texts) <= limit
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
    fn an_estimate_widens_only_past_what_no_profile_holds() {
        let past = store_packages_past(READ_RULES_LIMIT);
        let mut spec = spec();
        spec.dependency_package_roots = vec![PathBuf::from("/lpm-store/v2/links")];

        spec.dependency_read_dirs = store_packages(past - 1);
        let within = render_profile(&spec, false).unwrap();
        spec.dependency_read_dirs = store_packages(past);
        let beyond = render_profile(&spec, false).unwrap();

        assert!(past > 4_000, "{past} store packages pass the limit");
        assert!(
            !widens(&within),
            "{} store packages are listed exactly",
            past - 1
        );
        assert!(widens(&beyond));
    }

    #[test]
    fn past_the_limit_only_the_package_roots_it_needs_are_granted() {
        let mut spec = spec();
        spec.dependency_package_roots = vec![
            PathBuf::from("/lpm-store/v2/links"),
            PathBuf::from("/lpm-store/v3/links"),
            PathBuf::from("/lpm-store/v9/links"),
        ];
        spec.dependency_read_dirs = store_packages(7_000);
        spec.dependency_read_dirs.push(PathBuf::from(
            "/lpm-store/v3/links/late@1.0.0+00000000000000aa/node_modules/late",
        ));
        spec.dependency_read_dirs
            .push(PathBuf::from("/lpm-store/secondary/tool"));

        let profile = render_profile(&spec, false).unwrap();

        assert!(widens(&profile));
        assert!(
            !profile.contains("(subpath \"/lpm-store/v3/links\")"),
            "a root whose folders fit once the larger one is granted stays exact"
        );
        assert!(profile.contains("late@1"));
        assert!(
            !profile.contains("/lpm-store/v9/links"),
            "a root holding none stays out"
        );
        assert!(
            !profile.contains("(subpath \"/lpm-store\")"),
            "the store itself is never granted"
        );
        assert!(
            profile.contains("secondary/tool"),
            "a folder outside the package roots stays exact"
        );
        assert!(
            !profile.contains("pkg-00001"),
            "no package of a granted root is listed"
        );
    }

    #[test]
    fn a_root_granted_one_at_a_time_takes_the_one_holding_the_most_rules_first() {
        let mut spec = spec();
        spec.dependency_package_roots = vec![
            PathBuf::from("/lpm-store/v3/links"),
            PathBuf::from("/lpm-store/v2/links"),
        ];
        spec.dependency_read_dirs = store_packages(50);
        spec.dependency_read_dirs.push(PathBuf::from(
            "/lpm-store/v3/links/late@1.0.0+00000000000000aa/node_modules/late",
        ));

        let (profile, reads) =
            render_profile_widening(&spec, false, false, None, DependencyWidening::Roots(1))
                .unwrap();

        assert_eq!(
            reads,
            DependencyReads {
                widened: vec![(PathBuf::from("/lpm-store/v2/links"), 50)],
                widenable: 2
            }
        );
        assert!(widens(&profile));
        assert!(!profile.contains("(subpath \"/lpm-store/v3/links\")"));
    }

    #[test]
    fn a_dependency_folder_at_the_filesystem_root_is_the_only_dependency_rule() {
        let mut spec = spec();
        spec.dependency_read_dirs = store_packages(3);
        spec.dependency_read_dirs.push(PathBuf::from("/"));

        let profile = render_profile(&spec, false).unwrap();

        assert!(profile.contains("(allow file-read* (subpath \"/\"))"));
        assert!(!profile.contains("pkg-0"), "{profile}");
    }

    #[test]
    fn a_dependency_folder_spelled_with_a_trailing_slash_grants_what_is_inside_it() {
        let mut spec = spec();
        spec.dependency_read_dirs = vec![PathBuf::from("/opt/tools/helper/")];

        let profile = render_profile(&spec, false).unwrap();

        assert!(
            profile.contains("/opt/tools/helper)(/.*)?$"),
            "the folder matches without its slash, so its files match too: {profile}"
        );
    }

    #[test]
    fn without_package_roots_a_profile_lists_every_dependency_folder() {
        let mut spec = spec();
        spec.dependency_read_dirs = store_packages(7_000);

        let profile = render_profile(&spec, false).unwrap();

        assert!(!widens(&profile));
        assert!(profile.contains("pkg-0"));
        assert!(
            !profile.contains("(subpath \"/lpm-store/v2/links/pkg-"),
            "even past the budget they stay regex rules"
        );
    }

    #[test]
    fn many_workspace_folders_leave_a_small_closure_listed_exactly() {
        let temp = tempfile::tempdir().unwrap();
        let ws = temp.path().canonicalize().unwrap();
        let mut spec = spec();
        spec.workspace_read_dirs = (0..250)
            .map(|index| {
                let dir = ws.join(format!(
                    "packages/a-rather-long-workspace-member-name-{index:04}-that-shares-little"
                ));
                std::fs::create_dir_all(&dir).unwrap();
                crate::WorkspaceReadDir {
                    dir,
                    excluded: Vec::new(),
                    names_checked_below: ws.clone(),
                }
            })
            .collect();
        spec.dependency_package_roots = vec![PathBuf::from("/lpm-store/v2/links")];
        spec.dependency_read_dirs = store_packages(5);

        let profile = render_profile(&spec, false).unwrap();

        assert!(!widens(&profile));
        assert!(profile.contains("pkg-00004"));
    }

    /// `path` as the workspace rules spell it inside an SBPL string: escaped
    /// for a regex, then for the string.
    fn spelled_in_rules(path: &Path) -> String {
        regex_escape_literal_path(path.to_str().unwrap())
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    }

    #[test]
    fn a_folder_granted_from_its_parent_is_denied_what_a_path_through_its_own_name_withholds() {
        let temp = tempfile::tempdir().unwrap();
        let ws = temp.path().canonicalize().unwrap();
        let config = ws.join(".config");
        std::fs::create_dir_all(&config).unwrap();
        let rule_end = "[gG][cC][lL][oO][uU][dD])(/.*)?)$";
        let mut spec = spec();
        spec.workspace_read_dirs = vec![crate::WorkspaceReadDir {
            dir: config.clone(),
            excluded: Vec::new(),
            names_checked_below: ws,
        }];

        let from_parent = render_profile(&spec, false).unwrap();
        spec.workspace_read_dirs[0].names_checked_below = config;
        let from_itself = render_profile(&spec, false).unwrap();

        assert!(from_parent.contains(rule_end), "{from_parent}");
        assert!(!from_itself.contains(rule_end), "{from_itself}");
    }

    #[test]
    fn a_workspace_folder_is_allowed_and_denied_what_it_withholds_by_shape() {
        let temp = tempfile::tempdir().unwrap();
        let member = temp.path().canonicalize().unwrap();
        let billing = member.join("packages/billing");
        let mut spec = spec();
        spec.workspace_read_dirs = vec![crate::WorkspaceReadDir {
            dir: member.clone(),
            excluded: vec![billing.clone()],
            names_checked_below: member.clone(),
        }];

        let profile = render_profile(&spec, false).unwrap();

        let folder = spelled_in_rules(&member);
        let allow = profile
            .find(&format!(
                "(allow file-read* (regex (string-append \"^({folder})(/.*)?$\")))"
            ))
            .expect("the folder is allowed");
        let denial = profile
            .find(&format!(
                "(deny file-read* (regex (string-append \"^({folder})/((([^n/]"
            ))
            .expect("what the folder withholds is denied by shape");
        let nested = profile
            .find(&format!(
                "(deny file-read* (regex (string-append \"^({})(/.*)?$\")))",
                spelled_in_rules(&billing)
            ))
            .expect("the nested project is denied");
        assert!(allow < denial && denial < nested, "{profile}");
    }

    #[test]
    fn a_long_regex_is_put_together_from_strings_sbpl_can_hold() {
        let pattern = format!("^{}\"\\\\.env$", "/folder".repeat(400));
        let mut out = String::new();

        push_regex_filter(&mut out, &pattern);

        let pieces: Vec<&str> = out
            .strip_prefix("(regex (string-append \"")
            .and_then(|rest| rest.strip_suffix("\"))"))
            .unwrap()
            .split("\" \"")
            .collect();
        assert!(pieces.len() > 2, "{out}");
        assert!(pieces.iter().all(|piece| piece.len() <= 1000), "{out}");
        let joined: String = pieces.concat().replace("\\\"", "\"").replace("\\\\", "\\");
        assert_eq!(joined, pattern);
    }

    #[test]
    fn factored_paths_match_each_path_and_what_is_inside_it_and_nothing_else() {
        let mut paths = vec![
            "/ws/ui",
            "/ws/ui-kit",
            "/ws/api",
            "/ws/a.b(c)",
            "/ws/\u{fc}n\u{ef}",
            "/ws/\u{fc}x",
            "/other/tree",
        ];
        paths.sort_unstable();
        let mut factored = String::from("^(");
        push_factored_paths(&mut factored, &paths);
        factored.push_str(")(/.*)?$");
        let matcher = regex::Regex::new(&factored).unwrap();

        for path in &paths {
            assert!(matcher.is_match(path), "{path} in {factored}");
            assert!(matcher.is_match(&format!("{path}/index.js")), "{factored}");
        }
        for other in [
            "/ws/u",
            "/ws/uix",
            "/ws/ui-ki",
            "/ws/ui-kitchen",
            "/ws/axb(c)",
            "/ws/\u{fc}",
            "/ws",
            "/other",
            "/ws/apix/index.js",
        ] {
            assert!(!matcher.is_match(other), "{other} in {factored}");
        }
        assert!(factored.starts_with("^(/(other/tree|ws/("), "{factored}");
    }

    /// The kernel's regex compiler crashes once it holds about 30 pending
    /// operators, some 14 nested groups of this output, as factoring names
    /// that start one another without a limit would make it.
    #[test]
    fn factored_paths_nest_no_deeper_than_the_kernel_compiles() {
        let names: Vec<String> = (1..=32)
            .map(|length| format!("/ws/packages/member-{}", "x".repeat(length)))
            .chain([
                "/ws/apps/web".to_owned(),
                "/ws/apps/web-admin/inner".to_owned(),
            ])
            .collect();
        let mut paths: Vec<&str> = names.iter().map(String::as_str).collect();
        paths.sort_unstable();
        let mut factored = String::new();

        push_factored_paths(&mut factored, &paths);

        let deepest = factored
            .chars()
            .scan(0_usize, |depth, character| {
                match character {
                    '(' => *depth += 1,
                    ')' => *depth -= 1,
                    _ => {}
                }
                Some(*depth)
            })
            .max();
        assert!(deepest <= Some(FACTORED_DEPTH), "{factored}");
        let matcher = regex::Regex::new(&format!("^({factored})(/.*)?$")).unwrap();
        for path in &paths {
            assert!(matcher.is_match(path), "{path} in {factored}");
        }
        for other in [
            "/ws/packages/member-",
            "/ws/packages/member-y",
            &format!("/ws/packages/member-{}", "x".repeat(33)),
            "/ws/apps/web-admin",
        ] {
            assert!(!matcher.is_match(other), "{other} in {factored}");
        }
    }

    /// Reads `path` with `/bin/cat` in `sandbox`: the exit code and output.
    fn cat_in(sandbox: &dyn crate::Sandbox, path: &Path) -> (i32, Vec<u8>) {
        let mut command = crate::SandboxedCommand::new("/bin/cat");
        command.args.push(path.into());
        command.stdout = crate::SandboxStdio::Piped;
        command.stderr = crate::SandboxStdio::Piped;
        let output = sandbox
            .spawn(command)
            .expect("sandbox-exec spawn")
            .wait_with_output()
            .expect("collect output");
        (output.status.code().unwrap_or(-1), output.stdout)
    }

    /// A sandbox reading `folders`, and the directories it lives on.
    struct FolderSandbox {
        sandbox: Box<dyn crate::Sandbox>,
        _project: tempfile::TempDir,
        _scratch: tempfile::TempDir,
    }

    fn reading_folders(folders: &[PathBuf]) -> FolderSandbox {
        let project = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let home = dirs::home_dir().unwrap();
        let spec = SandboxSpec {
            package_dir: home.join(".lpm/store/testpkg@0.1.0"),
            project_dir: project.path().to_path_buf(),
            package_name: "testpkg".into(),
            package_version: "0.1.0".into(),
            store_root: home.join(".lpm/store"),
            home_dir: home,
            tmpdir: scratch.path().to_path_buf(),
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            workspace_read_dirs: folders
                .iter()
                .map(|folder| crate::WorkspaceReadDir {
                    dir: folder.clone(),
                    names_checked_below: folder.clone(),
                    excluded: Vec::new(),
                })
                .collect(),
            extra_write_dirs: Vec::new(),
        };
        let sandbox = crate::new_for_platform_with_options(
            spec,
            crate::SandboxMode::Enforce,
            crate::SandboxOptions::default(),
        )
        .unwrap();
        FolderSandbox {
            sandbox,
            _project: project,
            _scratch: scratch,
        }
    }

    /// Makes `folders`, gives the first and the last a module and a secret,
    /// and checks a sandbox reading them all reads each module and neither
    /// secret: its profile applies.
    fn assert_the_last_folder_is_read_without_its_secret(folders: &[PathBuf]) {
        for folder in folders {
            std::fs::create_dir_all(folder).unwrap();
        }
        let ends = [folders.first().unwrap(), folders.last().unwrap()];
        for folder in ends {
            std::fs::write(folder.join("index.js"), "module.exports = 1;\n").unwrap();
            std::fs::write(folder.join(".env"), "SECRET=1\n").unwrap();
        }
        let reading = reading_folders(folders);

        for folder in ends {
            let (code, stdout) = cat_in(&*reading.sandbox, &folder.join("index.js"));
            assert_eq!(code, 0, "{}", folder.display());
            assert_eq!(stdout, b"module.exports = 1;\n");
            let (code, stdout) = cat_in(&*reading.sandbox, &folder.join(".env"));
            assert_ne!(code, 0, "{}: its secret stays denied", folder.display());
            assert!(stdout.is_empty());
        }
    }

    /// Names that start one another: `a`, `ab`, `abc`, …
    fn prefix_chain(count: usize) -> Vec<String> {
        (1..=count)
            .map(|length| ('a'..='z').cycle().take(length).collect())
            .collect()
    }

    /// Names that each add a step before the last: `a`, `ba`, `bba`, …
    fn ladder(count: usize) -> Vec<String> {
        (0..count)
            .map(|steps| format!("{}a", "b".repeat(steps)))
            .collect()
    }

    /// `count` distinct names of `length` letters `a` and `b`, the same
    /// every run.
    fn random_ab_names(count: usize, length: usize) -> Vec<String> {
        let mut seed: u64 = 7;
        let mut names = std::collections::BTreeSet::new();
        while names.len() < count {
            let name: String = (0..length)
                .map(|_| {
                    seed = seed
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    if seed >> 63 == 0 { 'a' } else { 'b' }
                })
                .collect();
            names.insert(name);
        }
        names.into_iter().collect()
    }

    /// The most operators the kernel's regex compiler holds pending at once
    /// for `regex`, read as an operator stack: `(` binds loosest, then `|`,
    /// then the concatenation between two atoms, and an operator pops those
    /// on the stack that bind as tightly. The compiler crashes at 32.
    fn pending_operators(regex: &str) -> usize {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Operator {
            Open,
            Or,
            Then,
        }
        let binding = |operator: Operator| match operator {
            Operator::Open => 0,
            Operator::Or => 1,
            Operator::Then => 2,
        };
        let mut stack: Vec<Operator> = Vec::new();
        let mut most = 0;
        let mut push = |stack: &mut Vec<Operator>, operator: Operator| {
            if operator != Operator::Open {
                while stack
                    .last()
                    .is_some_and(|top| binding(*top) >= binding(operator))
                {
                    stack.pop();
                }
            }
            stack.push(operator);
            most = most.max(stack.len());
        };
        let mut after_atom = false;
        let mut characters = regex.chars();
        while let Some(character) = characters.next() {
            match character {
                '(' => {
                    if after_atom {
                        push(&mut stack, Operator::Then);
                    }
                    push(&mut stack, Operator::Open);
                    after_atom = false;
                }
                ')' => {
                    while stack.pop().is_some_and(|top| top != Operator::Open) {}
                    after_atom = true;
                }
                '|' => {
                    push(&mut stack, Operator::Or);
                    after_atom = false;
                }
                '?' | '*' | '+' => after_atom = true,
                _ => {
                    if after_atom {
                        push(&mut stack, Operator::Then);
                    }
                    match character {
                        '\\' => {
                            characters.next();
                        }
                        '[' => for _ in characters.by_ref().take_while(|inner| *inner != ']') {},
                        _ => {}
                    }
                    after_atom = true;
                }
            }
        }
        most
    }

    /// The counter matches what the compiler was seen to hold: a ladder
    /// factored at this depth holds 19, more than if each group opened
    /// right after its `|`; a level deeper passes the bound the rules are
    /// held to, and ten deep reaches the 32 the compiler crashes at.
    #[test]
    fn the_operator_count_matches_what_the_kernel_compiler_holds() {
        let ladder: Vec<String> = ladder(64)
            .into_iter()
            .map(|name| format!("/Users/someone/ws/{name}"))
            .collect();
        let mut paths: Vec<&str> = ladder.iter().map(String::as_str).collect();
        paths.sort_unstable();
        let regex = |cap: usize| {
            let mut factored = String::new();
            push_factored_paths_capped(&mut factored, &paths, cap);
            format!("^({factored})(/.*)?$")
        };

        let at_this_depth = regex(FACTORED_DEPTH);
        assert_eq!(pending_operators(&at_this_depth), 19, "{at_this_depth}");
        assert!(pending_operators(&at_this_depth.replace("|b(", "|(")) < 19);
        assert!(pending_operators(&regex(FACTORED_DEPTH + 1)) > 20);
        assert!(pending_operators(&regex(10)) >= 32);
    }

    #[test]
    fn the_workspace_rules_hold_well_under_the_operators_the_kernel_compiles() {
        let shape = withheld_shape();
        // Well under the 32 the compiler crashes at: the rules peak at 19,
        // and a deeper factoring would pass this.
        let most = 20;
        let below = stems_below_the_factoring_depth("/Users/someone/ws", 4);
        for names in [
            prefix_chain(64),
            ladder(64),
            random_ab_names(400, 20),
            below,
        ] {
            let paths_owned: Vec<String> = names
                .iter()
                .map(|name| format!("/Users/someone/ws/{name}"))
                .collect();
            let mut paths: Vec<&str> = paths_owned.iter().map(String::as_str).collect();
            paths.sort_unstable();
            for chunk in regex_path_chunks(&paths) {
                let mut factored = String::new();
                push_factored_paths(&mut factored, chunk);
                assert!(!factored.contains("|("), "{factored}");
                for regex in [
                    format!("^({factored})(/.*)?$"),
                    format!("^({factored})/({shape})$"),
                ] {
                    let operators = pending_operators(&regex);
                    assert!(operators <= most, "{operators} pending in {regex}");
                }
            }
        }
    }

    #[test]
    fn folders_named_as_a_chain_a_ladder_and_random_letters_are_read_at_runtime() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path().canonicalize().unwrap();
        for (set, names) in [
            ("chain", prefix_chain(24)),
            ("ladder", ladder(24)),
            ("random", random_ab_names(400, 20)),
        ] {
            let folders: Vec<PathBuf> =
                names.iter().map(|name| root.join(set).join(name)).collect();
            assert_the_last_folder_is_read_without_its_secret(&folders);
        }
    }

    #[test]
    fn folders_of_hyphenated_names_branching_eight_deep_are_read_at_runtime() {
        let workspace = tempfile::tempdir().unwrap();
        let packages = workspace.path().canonicalize().unwrap().join("packages");
        let mut folders = Vec::new();
        let mut stem = String::from("app");
        for _ in 0..8 {
            folders.push(packages.join(format!("{stem}-a")));
            stem.push_str("-b");
            folders.push(packages.join(&stem));
        }

        assert_the_last_folder_is_read_without_its_secret(&folders);
    }

    #[test]
    fn twelve_folders_each_in_a_directory_below_the_last_are_read_at_runtime() {
        let workspace = tempfile::tempdir().unwrap();
        let mut directory = workspace.path().canonicalize().unwrap().join("nested");
        let mut folders = Vec::new();
        for _ in 0..12 {
            folders.push(directory.join("leaf"));
            directory.push("sub");
        }

        assert_the_last_folder_is_read_without_its_secret(&folders);
    }

    #[test]
    fn sixty_four_folders_named_as_starts_of_one_another_are_read_at_runtime() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path().canonicalize().unwrap();
        let folders: Vec<PathBuf> = (1..=64)
            .map(|length| root.join(format!("p{}", "a".repeat(length))))
            .collect();

        assert_the_last_folder_is_read_without_its_secret(&folders);
    }

    /// Paths that branch more times than the factoring nests, then share a
    /// long stem, each spell the stem whole past the last group.
    fn long_stems_past_the_factoring_depth(root: &str, count: usize) -> Vec<String> {
        let stem = "long.stem".repeat(22);
        let shallow = ["a", "ba", "bba"];
        let deep = ["bbba", "bbbba", "bbbbba", "bbbbbb"];
        shallow
            .iter()
            .map(|branch| format!("{root}/p-{branch}/{stem}/000"))
            .chain((0..count).map(|index| {
                let branch = deep[index % deep.len()];
                format!("{root}/p-{branch}/{stem}/{index:04}")
            }))
            .collect()
    }

    /// Groups whose folders share a long stem just below the factoring
    /// depth: a ladder of five names, then many folders under one stem.
    fn stems_below_the_factoring_depth(root: &str, groups: usize) -> Vec<String> {
        let stem = "longstem".repeat(23);
        let mut folders = Vec::new();
        for group in 0..groups {
            for steps in 0..5 {
                folders.push(format!("{root}/{group:02x}/{}a", "b".repeat(steps)));
            }
            for index in 0..34 {
                folders.push(format!("{root}/{group:02x}/bbbbb/{stem}-{index:03}"));
            }
        }
        folders
    }

    #[test]
    fn a_stem_folders_share_below_the_factoring_depth_is_written_once() {
        let names = stems_below_the_factoring_depth("/Users/someone/ws", 1);
        let mut paths: Vec<&str> = names.iter().map(String::as_str).collect();
        paths.sort_unstable();
        let mut factored = String::new();

        push_factored_paths(&mut factored, &paths);

        assert_eq!(
            factored.matches("longstem".repeat(23).as_str()).count(),
            1,
            "{factored}"
        );
        let matcher = regex::Regex::new(&format!("^({factored})(/.*)?$")).unwrap();
        for path in &paths {
            assert!(matcher.is_match(path), "{path} in {factored}");
        }
        for other in [
            "/Users/someone/ws/00/bbbbb",
            "/Users/someone/ws/00/bb",
            "/Users/someone/ws/00/bbbbba",
        ] {
            assert!(!matcher.is_match(other), "{other} in {factored}");
        }
    }

    #[test]
    fn stems_below_the_factoring_depth_make_a_profile_that_applies_at_runtime() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path().canonicalize().unwrap();
        let folders: Vec<PathBuf> = stems_below_the_factoring_depth(root.to_str().unwrap(), 62)
            .into_iter()
            .map(PathBuf::from)
            .collect();

        assert_the_last_folder_is_read_without_its_secret(&folders);
    }

    #[test]
    fn the_measured_length_of_factored_paths_is_the_length_written() {
        let stems = long_stems_past_the_factoring_depth("/Users/some one/w.s", 40);
        let chain: Vec<String> = (1..=40)
            .map(|length| format!("/ws/packages/member-{}", "x".repeat(length)))
            .collect();
        let mixed: Vec<String> = [
            "/ws/ui",
            "/ws/ui-kit",
            "/ws/a.b(c)",
            "/ws/\u{fc}n\u{ef}",
            "/ws/\u{fc}x",
            "/other/tree",
        ]
        .map(String::from)
        .to_vec();
        let below = stems_below_the_factoring_depth("/Users/someone/ws", 2);
        for names in [stems, chain, mixed, below] {
            let mut paths: Vec<&str> = names.iter().map(String::as_str).collect();
            paths.sort_unstable();
            for end in 1..=paths.len() {
                let mut factored = String::new();
                push_factored_paths(&mut factored, &paths[..end]);
                assert_eq!(factored_len(&paths[..end]), factored.len(), "{factored}");
            }
        }
    }

    #[test]
    fn every_run_of_workspace_rules_fits_the_budget_as_it_is_written() {
        let names = long_stems_past_the_factoring_depth("/Users/someone/work/ws", 1_000);
        let mut paths: Vec<&str> = names.iter().map(String::as_str).collect();
        paths.sort_unstable();

        let chunks = regex_path_chunks(&paths);

        assert_eq!(chunks.concat(), paths);
        for chunk in &chunks {
            let mut factored = String::new();
            push_factored_paths(&mut factored, chunk);
            assert!(
                chunk.len() == 1 || factored.len() <= REGEX_PATH_BUDGET,
                "a run of {} paths writes {} bytes",
                chunk.len(),
                factored.len()
            );
        }
    }

    #[test]
    fn long_stems_past_the_factoring_depth_make_a_profile_that_applies_at_runtime() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path().canonicalize().unwrap();
        let folders: Vec<PathBuf> =
            long_stems_past_the_factoring_depth(root.to_str().unwrap(), 300)
                .into_iter()
                .map(PathBuf::from)
                .collect();

        assert_the_last_folder_is_read_without_its_secret(&folders);
    }

    /// A workspace whose folders a script reads by the thousand gets a
    /// profile of several rules that the system applies: the folders at the
    /// ends of each rule, and the first and last, are read and their
    /// secrets aren't, and a folder no rule names isn't read at all.
    #[test]
    fn a_thousand_workspace_folders_split_across_rules_are_each_read_at_runtime() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let packages = workspace.path().canonicalize().unwrap().join("packages");
        // Names that differ from their first character share little, so a
        // rule holds a few hundred of them.
        let folders: Vec<PathBuf> = (0..1_000)
            .map(|index| packages.join(format!("{index:04}-member-with-a-descriptive-name")))
            .collect();
        for folder in &folders {
            std::fs::create_dir_all(folder).unwrap();
            std::fs::write(folder.join("index.js"), "module.exports = 1;\n").unwrap();
            std::fs::write(folder.join(".env"), "SECRET=1\n").unwrap();
        }
        let ungranted = packages.join("0500-ungranted-member");
        std::fs::create_dir_all(&ungranted).unwrap();
        std::fs::write(ungranted.join("index.js"), "UNGRANTED\n").unwrap();
        let home = dirs::home_dir().unwrap();
        let spec = SandboxSpec {
            package_dir: home.join(".lpm/store/testpkg@0.1.0"),
            project_dir: project.path().to_path_buf(),
            package_name: "testpkg".into(),
            package_version: "0.1.0".into(),
            store_root: home.join(".lpm/store"),
            home_dir: home,
            tmpdir: scratch.path().to_path_buf(),
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: Vec::new(),
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            workspace_read_dirs: folders
                .iter()
                .map(|folder| crate::WorkspaceReadDir {
                    dir: folder.clone(),
                    names_checked_below: folder.clone(),
                    excluded: Vec::new(),
                })
                .collect(),
            extra_write_dirs: Vec::new(),
        };
        let mut sorted: Vec<&str> = folders
            .iter()
            .map(|folder| folder.to_str().unwrap())
            .collect();
        sorted.sort_unstable();
        let chunks = regex_path_chunks(&sorted);
        assert!(
            chunks.len() > 2,
            "the folders take several rules: {}",
            chunks.len()
        );
        let mut checked = vec![sorted[0], sorted[sorted.len() - 1]];
        for pair in chunks.windows(2) {
            checked.push(pair[0][pair[0].len() - 1]);
            checked.push(pair[1][0]);
        }
        let sandbox = crate::new_for_platform_with_options(
            spec,
            crate::SandboxMode::Enforce,
            crate::SandboxOptions::default(),
        )
        .unwrap();

        for folder in checked.iter().map(Path::new) {
            let (code, stdout) = cat_in(&*sandbox, &folder.join("index.js"));
            assert_eq!(code, 0, "{}", folder.display());
            assert_eq!(stdout, b"module.exports = 1;\n");
            let (code, stdout) = cat_in(&*sandbox, &folder.join(".env"));
            assert_ne!(code, 0, "{}: its secret stays denied", folder.display());
            assert!(stdout.is_empty());
        }
        let (code, stdout) = cat_in(&*sandbox, &ungranted.join("index.js"));
        assert_ne!(code, 0, "a folder no rule names isn't read");
        assert!(stdout.is_empty());
    }

    #[test]
    fn workspace_rules_are_cut_into_runs_the_kernel_takes_covering_every_path() {
        let names: Vec<String> = (0..3_000)
            .map(|index| {
                format!("/Users/someone/work/monorepo/packages/{index:05}-member-with-a-long-name")
            })
            .collect();
        let mut paths: Vec<&str> = names.iter().map(String::as_str).collect();
        paths.sort_unstable();

        let chunks = regex_path_chunks(&paths);

        assert!(chunks.len() > 1);
        assert_eq!(chunks.concat(), paths);
        for chunk in &chunks {
            let mut factored = String::new();
            push_factored_paths(&mut factored, chunk);
            assert!(factored.len() <= REGEX_PATH_BUDGET, "{}", factored.len());
        }
        let long = "/l".repeat(REGEX_PATH_BUDGET);
        assert_eq!(
            regex_path_chunks(&[long.as_str()]),
            vec![&[long.as_str()][..]]
        );
    }

    #[test]
    fn the_withheld_shape_matches_what_a_workspace_folder_withholds_below_it() {
        let matcher = regex::Regex::new(&format!("^/ws/({})$", withheld_shape())).unwrap();

        for withheld in [
            ".env",
            "config/.ENV.production",
            ".pem",
            "sub/.key",
            "deploy/Server.KEY",
            "tools/.aws/credentials",
            "tools/.config/gcloud/creds.db",
            "secrets/token",
            ".git",
            "vendor/.GIT/config",
            "sub/.Lpm/state.json",
            "target/debug/out.js",
            "Coverage/lcov.info",
            "apps/web/.next/server.js",
            "tools/.\u{212A}ube/config",
            "tools/.\u{17F}sh/known_hosts",
            ".lpm/wrappers/pkg/node_modules/pkg/state.json",
            "secrets/node_modules/api.key",
            ".git/node_modules/hook.js",
            "target/node_modules/out.js",
            "apps/web/.next/node_modules/chunk.js",
        ] {
            assert!(matcher.is_match(&format!("/ws/{withheld}")), "{withheld}");
        }
        for readable in [
            "index.js",
            "lib/target/node.js",
            "src/coverage/report.js",
            "src/.cache/entry.js",
            "x.pem.js",
            "environment.js",
            "node_modules/dep/.npmrc",
            "node_modules/.lpm/compat/index.js",
            "node_modules/.lpm/compat/dep@1.0.0/node_modules/dep/index.js",
            "node_modules/dep/secrets/token.js",
            "lib/target/node_modules/dep/index.js",
            "node_modules_x/index.js",
        ] {
            assert!(!matcher.is_match(&format!("/ws/{readable}")), "{readable}");
        }
    }

    /// A volume that folds names opens `.kube` by the Kelvin sign and `.ssh`
    /// by the long s, so the shapes name them too.
    #[test]
    fn the_withheld_shape_spells_every_letter_as_a_folding_volume_reads_it() {
        let shape = withheld_shape();

        assert!(shape.contains("(k|K|\u{212A})"), "{shape}");
        assert!(shape.contains("(s|S|\u{17F})"), "{shape}");
        assert!(shape.contains(r"\.[eE][nN][vV]"), "{shape}");
        assert!(!shape.contains("env"), "every letter is a class: {shape}");
    }

    #[test]
    fn a_fully_read_project_is_allowed_after_the_workspace_denials_it_overrides() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().canonicalize().unwrap();
        let member = project.join("packages/helper");
        std::fs::create_dir_all(&member).unwrap();
        let mut spec = spec();
        spec.project_dir = project.clone();
        spec.read_project_full = true;
        spec.workspace_read_dirs = vec![crate::WorkspaceReadDir {
            dir: member.clone(),
            names_checked_below: member.clone(),
            excluded: Vec::new(),
        }];

        let profile = render_profile(&spec, false).unwrap();

        let denial = profile
            .find(&format!("^({})/(", spelled_in_rules(&member)))
            .expect("the member's denials");
        let project_allow = profile
            .rfind(&format!("(subpath \"{}\")", project.display()))
            .expect("the project is allowed");
        assert!(
            denial < project_allow,
            "approving the whole project covers its members:\n{profile}"
        );
    }

    #[test]
    fn folders_inside_folders_are_allowed_after_the_denials_of_the_folders_holding_them() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let helper = root.join("packages/helper");
        let dist = helper.join("dist");
        let other = root.join("packages/other");
        for dir in [&dist, &other] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let mut spec = spec();
        spec.workspace_read_dirs = [
            (&root, vec![helper.clone()]),
            (&dist, vec![]),
            (&other, vec![]),
        ]
        .into_iter()
        .map(|(dir, excluded)| crate::WorkspaceReadDir {
            dir: dir.clone(),
            names_checked_below: dir.clone(),
            excluded,
        })
        .collect();

        let profile = render_profile(&spec, false).unwrap();

        let root_allow = profile
            .find(&format!("^({})(/.*)?$", spelled_in_rules(&root)))
            .unwrap();
        let helper_denial = profile
            .find(&format!("^({})(/.*)?$", spelled_in_rules(&helper)))
            .unwrap();
        // `dist` and `other` don't hold each other: one rule names both.
        let packages = spelled_in_rules(&root.join("packages"));
        let level_allow = profile
            .find(&format!("^({packages}/(helper/dist|other))(/.*)?$"))
            .unwrap_or_else(|| panic!("folders of one level share a rule:\n{profile}"));
        assert!(
            root_allow < helper_denial && helper_denial < level_allow,
            "{profile}"
        );
    }

    #[test]
    fn a_workspace_profile_does_not_grow_with_the_files_its_folder_withholds() {
        let temp = tempfile::tempdir().unwrap();
        let member = temp.path().canonicalize().unwrap();
        std::fs::write(member.join("index.js"), "module.exports = 1;").unwrap();
        let mut spec = spec();
        spec.workspace_read_dirs = vec![crate::WorkspaceReadDir {
            dir: member.clone(),
            names_checked_below: member.clone(),
            excluded: Vec::new(),
        }];
        let before = render_profile(&spec, false).unwrap();

        for index in 0..500 {
            std::fs::write(member.join(format!("key-{index:03}.pem")), "k").unwrap();
            std::fs::create_dir_all(member.join(format!("pkg-{index:03}/.git"))).unwrap();
        }
        let after = render_profile(&spec, false).unwrap();

        assert_eq!(before, after, "the denials name shapes, never files");
    }

    #[test]
    fn the_workspace_folders_come_before_every_other_read_allow() {
        let temp = tempfile::tempdir().unwrap();
        let member = temp.path().canonicalize().unwrap();
        let mut spec = spec();
        spec.workspace_read_dirs = vec![crate::WorkspaceReadDir {
            dir: member.clone(),
            names_checked_below: member.clone(),
            excluded: Vec::new(),
        }];

        let profile = render_profile(&spec, false).unwrap();

        let folder = profile
            .find(&format!("^({})(/.*)?$", spelled_in_rules(&member)))
            .expect("the folder is allowed");
        let package = profile
            .find("(subpath \"/lpm-store/prisma@5.22.0\")")
            .expect("the package is allowed");
        assert!(folder < package, "{profile}");
    }

    #[test]
    fn profile_starts_with_deny_default() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(p.starts_with("(version 1)\n(deny default)\n"));
    }

    #[test]
    fn profile_contains_package_dir_in_read_write_and_socket_allows() {
        let p = render_profile(&spec(), false).unwrap();
        // Once each in the file-read*, file-write* and Unix-socket allows.
        assert_eq!(
            p.matches("/lpm-store/prisma@5.22.0").count(),
            3,
            "package_dir must appear in the read, write and socket allow lists — got profile:\n{p}"
        );
    }

    #[test]
    fn default_profile_refuses_unix_sockets_outside_the_scripts_own_directories() {
        let p = render_profile(&spec(), false).unwrap();
        let network = p.find("(allow network*)\n").expect("network allowed");
        let deny = p
            .find("(deny network-outbound (remote unix-socket))\n")
            .expect("every Unix socket refused first");
        let allows = &p[deny..];
        assert!(
            network < deny,
            "the socket deny must follow the network allow: {p}"
        );
        for allowed in [
            "(remote unix-socket (path-literal \"/private/var/run/mDNSResponder\"))",
            "(remote unix-socket (path-literal \"/private/var/run/syslog\"))",
            "(remote unix-socket (subpath \"/lpm-store/prisma@5.22.0\"))",
            "(remote unix-socket (subpath \"/var/folders/xx/T\"))",
        ] {
            assert!(
                allows.contains(allowed),
                "missing {allowed} after the deny: {p}"
            );
        }
        assert!(
            !allows.contains("/home/u\""),
            "the home directory's sockets stay refused: {p}"
        );
    }

    /// A real file to approve, outside every root the test spec writes.
    fn approved_fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::Builder::new()
            .prefix("lpm-approved-sock-")
            .tempdir_in("/private/tmp")
            .unwrap();
        let socket = dir.path().join("Listeners");
        std::fs::write(&socket, "").unwrap();
        (dir, socket)
    }

    fn socket_allows(profile: &str) -> &str {
        let deny = profile
            .find(UNIX_SOCKET_REFUSAL)
            .expect("the default profile refuses Unix sockets first");
        &profile[deny..]
    }

    #[test]
    fn an_approved_socket_is_allowed_by_its_exact_path() {
        let (_dir, socket) = approved_fixture();
        let mut spec = spec();
        spec.unix_socket_connect_allow = vec![socket.clone()];
        let p = render_profile(&spec, false).unwrap();
        let rule = format!(
            "(remote unix-socket (path-literal \"{}\"))",
            socket.display()
        );
        assert!(socket_allows(&p).contains(&rule), "{p}");
    }

    #[test]
    fn an_approved_socket_reached_through_a_link_scripts_can_write_is_left_out() {
        let (_dir, socket) = approved_fixture();
        let script_tmp = tempfile::tempdir().unwrap();
        let link = script_tmp.path().join("agent.sock");
        std::os::unix::fs::symlink(&socket, &link).unwrap();
        let mut spec = spec();
        spec.tmpdir = script_tmp.path().to_path_buf();
        spec.unix_socket_connect_allow = vec![link];
        let p = render_profile(&spec, false).unwrap();
        assert!(
            !p.contains(&format!("{}", socket.display())),
            "a link a script could repoint chose the allowed socket: {p}"
        );
    }

    #[test]
    fn an_approved_socket_that_cant_be_resolved_is_left_out_without_failing_the_profile() {
        let mut spec = spec();
        spec.unix_socket_connect_allow = vec![PathBuf::from("/private/tmp/lpm-no-such-agent/sock")];
        let p = render_profile(&spec, false).unwrap();
        assert!(!p.contains("lpm-no-such-agent"), "{p}");
    }

    #[test]
    fn build_cache_isolation_approves_no_socket() {
        let (_dir, socket) = approved_fixture();
        let mut spec = spec();
        spec.unix_socket_connect_allow = vec![socket.clone()];
        let p = render_profile_with_isolation(&spec, false, true).unwrap();
        assert!(!p.contains(&format!("{}", socket.display())), "{p}");
    }

    #[test]
    fn a_relative_approved_socket_is_left_out() {
        let mut spec = spec();
        spec.unix_socket_connect_allow = vec![PathBuf::from("agent.sock")];
        let p = render_profile(&spec, false).unwrap();
        assert!(!p.contains("agent.sock"), "{p}");
    }

    #[test]
    fn a_socket_approved_under_two_spellings_is_allowed_once() {
        let (_dir, socket) = approved_fixture();
        let tmp_spelling = Path::new("/tmp").join(socket.strip_prefix("/private/tmp").unwrap());
        let mut spec = spec();
        spec.unix_socket_connect_allow = vec![socket.clone(), tmp_spelling];
        let p = render_profile(&spec, false).unwrap();
        let rule = format!(
            "(remote unix-socket (path-literal \"{}\"))",
            socket.display()
        );
        assert_eq!(p.matches(&rule).count(), 1, "{p}");
    }

    #[test]
    fn approved_write_dirs_are_socket_dirs_unless_the_build_cache_isolates_the_script() {
        let mut spec = spec();
        spec.extra_write_dirs = vec![PathBuf::from("/lpm-extra/out")];
        let rule = "(remote unix-socket (subpath \"/lpm-extra/out\"))";
        let default = render_profile(&spec, false).unwrap();
        assert!(socket_allows(&default).contains(rule), "{default}");
        let isolated = render_profile_with_isolation(&spec, false, true).unwrap();
        assert!(!socket_allows(&isolated).contains(rule), "{isolated}");
        assert!(
            socket_allows(&isolated)
                .contains("(remote unix-socket (subpath \"/lpm-store/prisma@5.22.0\"))"),
            "{isolated}"
        );
    }

    #[test]
    fn log_only_reports_unix_sockets_outside_the_allowlist_instead_of_refusing_them() {
        let p = render_logonly_profile(&spec(), false).unwrap();
        assert!(!p.contains(UNIX_SOCKET_REFUSAL), "{p}");
        let report = p
            .find(UNIX_SOCKET_REPORT)
            .expect("unlisted sockets are reported");
        assert!(
            p[report..].contains("(remote unix-socket (subpath \"/lpm-store/prisma@5.22.0\"))"),
            "the allowlist stays silent after the report rule: {p}"
        );
    }

    #[test]
    fn strict_mode_refuses_the_network_services_after_allowing_mach_lookups() {
        let p = render_profile(&spec(), true).unwrap();
        let allow = p
            .find("(allow mach-lookup)\n")
            .expect("Mach lookups are allowed");
        let refusal = p
            .find(NETWORK_SERVICE_REFUSAL)
            .expect("strict mode refuses the network services");
        assert!(
            refusal > allow,
            "the refusal must follow the allow, which would otherwise win: {p}"
        );
    }

    /// One SBPL form: a list, a string (plain or `#"…"`), or a symbol.
    enum Form {
        List(Vec<Form>),
        Text(String),
        Symbol(String),
    }

    /// The top-level forms of an SBPL profile, without its `;` comments.
    fn read_forms(profile: &str) -> Vec<Form> {
        fn read_string(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
            let mut text = String::new();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => text.extend(chars.next()),
                    '"' => return text,
                    c => text.push(c),
                }
            }
            panic!("an unterminated string");
        }
        fn read_items(
            chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
            nested: bool,
        ) -> Vec<Form> {
            let mut items = Vec::new();
            while let Some(c) = chars.next() {
                match c {
                    ';' => {
                        for c in chars.by_ref() {
                            if c == '\n' {
                                break;
                            }
                        }
                    }
                    '(' => items.push(Form::List(read_items(chars, true))),
                    ')' => {
                        assert!(nested, "an unbalanced ')'");
                        return items;
                    }
                    '"' => items.push(Form::Text(read_string(chars))),
                    '#' if chars.peek() == Some(&'"') => {
                        chars.next();
                        items.push(Form::Text(read_string(chars)));
                    }
                    '#' if chars.peek() == Some(&'\\') => {
                        chars.next();
                        let literal = chars.next().expect("a character after #\\");
                        items.push(Form::Symbol(format!("#\\{literal}")));
                    }
                    c if c.is_whitespace() => {}
                    c => {
                        let mut symbol = String::from(c);
                        while let Some(&next) = chars.peek() {
                            if next.is_whitespace() || "()\";".contains(next) {
                                break;
                            }
                            symbol.push(next);
                            chars.next();
                        }
                        items.push(Form::Symbol(symbol));
                    }
                }
            }
            assert!(!nested, "an unclosed '('");
            items
        }
        read_items(&mut profile.chars().peekable(), false)
    }

    /// What a profile definition grants Mach lookups to: exact global names,
    /// and every other kind of filter, such as a prefix or a bundled XPC
    /// service, written as `(kind value)`.
    #[derive(Debug, Default, PartialEq)]
    struct Granted {
        names: Vec<String>,
        other: Vec<String>,
    }

    /// `form` written back as SBPL, for messages.
    fn render(form: &Form) -> String {
        match form {
            Form::List(items) => format!(
                "({})",
                items.iter().map(render).collect::<Vec<_>>().join(" ")
            ),
            Form::Text(text) => format!("{text:?}"),
            Form::Symbol(symbol) => symbol.clone(),
        }
    }

    /// Every `(define (name) …)` among the top-level `forms`, by name, with
    /// its parameters. A name defined twice fails, since the reader can't
    /// tell which body Seatbelt would use.
    fn definitions_in<'a>(
        forms: &'a [Form],
        files: &str,
    ) -> std::collections::BTreeMap<&'a str, (usize, &'a [Form])> {
        let mut definitions = std::collections::BTreeMap::new();
        for form in forms {
            if let Form::List(items) = form
                && let [Form::Symbol(define), Form::List(header), body @ ..] = items.as_slice()
                && define == "define"
                && let [Form::Symbol(name), parameters @ ..] = header.as_slice()
            {
                assert!(
                    definitions
                        .insert(name.as_str(), (parameters.len(), body))
                        .is_none(),
                    "{files} define ({name}) twice"
                );
            }
        }
        definitions
    }

    /// Whether a condition grants with network access (`Some(true)`), only
    /// without it (`Some(false)`), or doesn't involve it (`None`). A condition
    /// that names network entitlements both ways is unsupported.
    fn network_polarity(condition: &Form) -> Result<Option<bool>, String> {
        match condition {
            Form::List(items) => match items.as_slice() {
                [Form::Symbol(head), Form::Text(name)]
                    if head == "entitlement"
                        && matches!(
                            name.as_str(),
                            "com.apple.security.network.client"
                                | "com.apple.security.network.server"
                        ) =>
                {
                    Ok(Some(true))
                }
                [Form::Symbol(head), inner] if head == "not" || head == "require-not" => {
                    Ok(network_polarity(inner)?.map(|polarity| !polarity))
                }
                items => {
                    let mut found = None;
                    for item in items {
                        match (found, network_polarity(item)?) {
                            (_, None) => {}
                            (None, polarity) => found = polarity,
                            (Some(a), Some(b)) if a == b => {}
                            _ => {
                                return Err(format!(
                                    "a mixed network condition: {}",
                                    render(condition)
                                ));
                            }
                        }
                    }
                    Ok(found)
                }
            },
            _ => Ok(None),
        }
    }

    struct Reader<'a> {
        definitions: std::collections::BTreeMap<&'a str, (usize, &'a [Form])>,
        granted: Granted,
    }

    impl<'a> Reader<'a> {
        /// Collects what `forms` grant Mach lookups to, as granted under
        /// network access: exact names on `allow mach-lookup` rules, following
        /// calls, each definition at most once per path.
        fn collect(&mut self, forms: &'a [Form], followed: &mut Vec<&'a str>) {
            for form in forms {
                let Form::List(items) = form else { continue };
                match items.as_slice() {
                    [Form::Symbol(action), rest @ ..] if action == "allow" => {
                        let operations = rest
                            .iter()
                            .take_while(|item| matches!(item, Form::Symbol(_)))
                            .collect::<Vec<_>>();
                        if !operations
                            .iter()
                            .any(|operation| matches!(operation, Form::Symbol(op) if op.starts_with("mach-lookup") || op == "mach*" || op == "default"))
                        {
                            continue;
                        }
                        let filters = &rest[operations.len()..];
                        if filters.is_empty() {
                            self.granted
                                .other
                                .push(format!("{} with no filter", render(form)));
                        }
                        for filter in filters {
                            match filter {
                                Form::List(parts)
                                    if matches!(parts.first(), Some(Form::Symbol(head)) if head == "global-name")
                                        && parts.len() > 1
                                        && parts[1..]
                                            .iter()
                                            .all(|part| matches!(part, Form::Text(_))) =>
                                {
                                    self.granted.names.extend(parts[1..].iter().filter_map(
                                        |part| match part {
                                            Form::Text(name) => Some(name.clone()),
                                            _ => None,
                                        },
                                    ));
                                }
                                filter => self.granted.other.push(render(filter)),
                            }
                        }
                    }
                    [Form::Symbol(head), condition, body @ ..]
                        if head == "when" || head == "unless" =>
                    {
                        match network_polarity(condition) {
                            Err(reason) => self.granted.other.push(reason),
                            Ok(polarity) => {
                                let grants = polarity.is_none_or(|p| p == (head == "when"));
                                if grants {
                                    self.collect(body, followed);
                                }
                            }
                        }
                    }
                    [Form::Symbol(head), condition, branches @ ..] if head == "if" => {
                        match network_polarity(condition) {
                            Err(reason) => self.granted.other.push(reason),
                            Ok(None) => self.collect(branches, followed),
                            Ok(Some(polarity)) => {
                                let branch = usize::from(!polarity);
                                self.collect(
                                    &branches[branch.min(branches.len())
                                        ..(branch + 1).min(branches.len())],
                                    followed,
                                );
                            }
                        }
                    }
                    [Form::Symbol(call), arguments @ ..]
                        if self.definitions.contains_key(call.as_str()) =>
                    {
                        let (parameters, body) = self.definitions[call.as_str()];
                        if parameters > 0 || !arguments.is_empty() {
                            self.granted.other.push(format!(
                                "{} calls a definition with arguments",
                                render(form)
                            ));
                        } else if !followed.contains(&call.as_str()) {
                            followed.push(call.as_str());
                            self.collect(body, followed);
                            followed.pop();
                        }
                    }
                    _ => self.collect(items, followed),
                }
            }
        }

        /// Collects the bodies of conditions anywhere in `forms` that grant
        /// only with network access.
        fn scan(&mut self, forms: &'a [Form]) {
            for form in forms {
                let Form::List(items) = form else { continue };
                if let [Form::Symbol(head), condition, rest @ ..] = items.as_slice()
                    && matches!(head.as_str(), "when" | "unless" | "if")
                {
                    match network_polarity(condition) {
                        Err(reason) => self.granted.other.push(reason),
                        Ok(Some(polarity)) => {
                            let gated: &'a [Form] = match head.as_str() {
                                "when" if polarity => rest,
                                "unless" if !polarity => rest,
                                "if" => {
                                    let branch = usize::from(!polarity);
                                    &rest[branch.min(rest.len())..(branch + 1).min(rest.len())]
                                }
                                _ => &[],
                            };
                            self.collect(gated, &mut Vec::new());
                            continue;
                        }
                        Ok(None) => {}
                    }
                }
                self.scan(items);
            }
        }
    }

    /// What `profiles`, as `(file, text)` pairs, grant Mach lookups to only
    /// with network access: through the named `definitions`, and, with
    /// `everywhere`, through every condition on a network entitlement.
    fn mach_names_granted_with_network(
        profiles: &[(&str, &str)],
        definitions: &[&str],
        everywhere: bool,
    ) -> Granted {
        let files = profiles
            .iter()
            .map(|(file, _)| *file)
            .collect::<Vec<_>>()
            .join(" or ");
        let forms = profiles
            .iter()
            .flat_map(|(_, text)| read_forms(text))
            .collect::<Vec<_>>();
        let mut reader = Reader {
            definitions: definitions_in(&forms, &files),
            granted: Granted::default(),
        };
        for definition in definitions {
            let Some((_, body)) = reader.definitions.get(definition).copied() else {
                panic!("{files} doesn't define ({definition})");
            };
            reader.collect(body, &mut vec![*definition]);
        }
        if everywhere {
            reader.scan(&forms);
        }
        reader.granted
    }

    /// What `(define (definition) …)` grants, read from `profiles`.
    fn mach_names_in_definition(profiles: &[(&str, &str)], definition: &str) -> Granted {
        mach_names_granted_with_network(profiles, &[definition], false)
    }

    fn granted(names: &[&str], other: &[&str]) -> Granted {
        Granted {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            other: other.iter().map(|filter| (*filter).to_owned()).collect(),
        }
    }

    #[test]
    fn the_profile_reader_skips_a_parenthesis_in_a_comment() {
        let profile = "(define (net)\n  (allow mach-lookup\n    (global-name \"a\" ; a ) in a comment\n                 \"b\")))\n";
        assert_eq!(
            mach_names_in_definition(&[("test.sb", profile)], "net"),
            granted(&["a", "b"], &[])
        );
    }

    #[test]
    fn the_profile_reader_reads_only_the_named_definition() {
        let profile = "(define (net) (allow mach-lookup (global-name \"a\")))\n\
                       (allow mach-lookup (global-name \"outside\"))\n\
                       ;; (define (net) (allow mach-lookup (global-name \"commented\")))\n\
                       (define (other) (allow mach-lookup (global-name \"c\")))\n";
        assert_eq!(
            mach_names_in_definition(&[("test.sb", profile)], "net"),
            granted(&["a"], &[])
        );
    }

    #[test]
    fn the_profile_reader_keeps_other_filters_apart_from_names() {
        let profile = "(define (net) (allow mach-lookup (global-name-prefix \"com.example.\") \
                       (xpc-service-name \"com.example.service\") (global-name #\"x\")))";
        assert_eq!(
            mach_names_in_definition(&[("test.sb", profile)], "net"),
            granted(
                &["x"],
                &[
                    "(global-name-prefix \"com.example.\")",
                    "(xpc-service-name \"com.example.service\")"
                ]
            )
        );
    }

    #[test]
    fn the_profile_reader_follows_calls_to_other_definitions() {
        let helpers = "(define (helper) (allow mach-lookup (global-name \"h\")))";
        let profile = "(define (net) (helper) (allow mach-lookup (global-name \"a\")))";
        assert_eq!(
            mach_names_in_definition(&[("helpers.sb", helpers), ("test.sb", profile)], "net"),
            granted(&["h", "a"], &[])
        );
    }

    #[test]
    fn the_profile_reader_collects_forms_gated_on_a_network_entitlement() {
        let profile = "(when (or (entitlement \"com.apple.security.network.client\") \
                       (entitlement \"com.apple.security.network.server\")) \
                       (allow mach-lookup (global-name \"gated\")))\n\
                       (when (entitlement \"com.example.other\") (allow mach-lookup (global-name \"other\")))\n\
                       (unless (entitlement \"com.apple.security.network.client\") \
                       (deny mach-lookup (global-name \"refused\")))\n\
                       (define (net) (allow mach-lookup (global-name \"a\")))";
        assert_eq!(
            mach_names_granted_with_network(&[("test.sb", profile)], &["net"], true),
            granted(&["a", "gated"], &[])
        );
    }

    fn sorted(mut granted: Granted) -> Granted {
        granted.names.sort();
        granted.other.sort();
        granted
    }

    #[test]
    fn the_profile_reader_reads_character_literals_as_one_token() {
        let profile = "(define (chars) (string-index \"a\" #\\\" #\\( #\\) #\\;))\n\
                       (define (net) (allow mach-lookup (global-name \"kept\")))";
        assert_eq!(
            mach_names_in_definition(&[("test.sb", profile)], "net"),
            granted(&["kept"], &[])
        );
    }

    #[test]
    fn the_profile_reader_takes_only_exact_names_on_mach_lookup_allows() {
        let profile = "(define (net)\n\
                       (allow mach-lookup (require-not (global-name \"inverted\")))\n\
                       (allow mach-lookup)\n\
                       (deny mach-lookup (global-name \"denied\"))\n\
                       (allow mach-register (global-name \"registered\"))\n\
                       (allow mach-lookup (global-name \"kept\")))";
        assert_eq!(
            mach_names_in_definition(&[("test.sb", profile)], "net"),
            granted(
                &["kept"],
                &[
                    "(require-not (global-name \"inverted\"))",
                    "(allow mach-lookup) with no filter"
                ]
            )
        );
    }

    #[test]
    fn the_profile_reader_follows_network_conditions_wherever_they_appear() {
        let profile = "(define (helper) (when (entitlement \"com.apple.security.network.client\") \
                       (allow mach-lookup (global-name \"in-helper\"))))\n\
                       (helper)\n\
                       (if (entitlement \"com.apple.security.network.server\") \
                       (allow mach-lookup (global-name \"then\")) (allow mach-lookup (global-name \"else\")))\n\
                       (when (not (entitlement \"com.apple.security.network.client\")) \
                       (allow mach-lookup (global-name \"offline\")))\n\
                       (unless (entitlement \"com.apple.security.network.client\") \
                       (allow mach-lookup (global-name \"also-offline\")))";
        assert_eq!(
            sorted(mach_names_granted_with_network(
                &[("test.sb", profile)],
                &[],
                true
            )),
            granted(&["in-helper", "then"], &[])
        );
    }

    #[test]
    fn the_profile_reader_reports_what_it_cannot_follow() {
        let profile = "(define (service name) (allow mach-lookup (global-name name)))\n\
                       (when (entitlement \"com.apple.security.network.client\") (service \"x\"))\n\
                       (when (or (entitlement \"com.apple.security.network.client\") \
                       (not (entitlement \"com.apple.security.network.server\"))) \
                       (allow mach-lookup (global-name \"mixed\")))";
        let granted = mach_names_granted_with_network(&[("test.sb", profile)], &[], true);
        assert!(granted.names.is_empty(), "{granted:?}");
        assert_eq!(granted.other.len(), 2, "{granted:?}");
        assert!(
            granted.other[0].contains("calls a definition with arguments"),
            "{granted:?}"
        );
        assert!(
            granted.other[1].starts_with("a mixed network condition"),
            "{granted:?}"
        );
    }

    #[test]
    #[should_panic(expected = "one.sb or two.sb define (net) twice")]
    fn the_profile_reader_refuses_a_definition_given_twice() {
        mach_names_in_definition(
            &[
                (
                    "one.sb",
                    "(define (net) (allow mach-lookup (global-name \"a\")))",
                ),
                (
                    "two.sb",
                    "(define (net) (allow mach-lookup (global-name \"b\")))",
                ),
            ],
            "net",
        );
    }

    #[test]
    #[should_panic(expected = "test.sb doesn't define (net)")]
    fn the_profile_reader_names_the_file_and_definition_it_cannot_find() {
        mach_names_in_definition(&[("test.sb", "(define (other) (allow default))")], "net");
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn strict_mode_refuses_every_service_apple_grants_only_with_network_access() {
        let files = [
            "/System/Library/Sandbox/Profiles/system.sb",
            "/System/Library/Sandbox/Profiles/appsandbox-common.sb",
            "/System/Library/Sandbox/Profiles/application.sb",
        ];
        let texts = files.map(|file| std::fs::read_to_string(file).expect("read Apple's profile"));
        let profiles = [
            (files[0], texts[0].as_str()),
            (files[1], texts[1].as_str()),
            (files[2], texts[2].as_str()),
        ];
        let granted =
            mach_names_granted_with_network(&profiles, &["system-network", "network-client"], true);
        assert!(
            granted.other.is_empty(),
            "this macOS grants Mach lookups only with network access through filters strict mode doesn't refuse by name: {:?}",
            granted.other
        );
        let exact = granted
            .names
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        let listed = STRICT_NETWORK_SERVICES
            .iter()
            .chain(BROKER_NETWORK_BYPASS_SERVICES.iter())
            .filter(|name| {
                !FETCHERS_APPLE_DOES_NOT_GATE.contains(name)
                    && !matches!(
                        **name,
                        "com.apple.nsurlsessiond-launchondemand"
                            | "com.apple.system.opendirectoryd.api"
                    )
            })
            .map(|name| (*name).to_owned())
            .collect::<std::collections::BTreeSet<_>>();
        let missing = exact.difference(&listed).collect::<Vec<_>>();
        assert!(
            missing.is_empty(),
            "this macOS grants these Mach services only with network access, and strict mode doesn't refuse them: {missing:?}"
        );
        let gone = listed.difference(&exact).collect::<Vec<_>>();
        assert!(
            gone.is_empty(),
            "this macOS no longer grants these listed services only with network access; check where they went before dropping them: {gone:?}"
        );
    }

    #[test]
    fn log_only_reports_every_network_refusal_wherever_it_appears() {
        let body = format!(
            "a\n{NETWORK_SERVICE_REFUSAL}b\n{UNIX_SOCKET_REFUSAL}c\n{NETWORK_SERVICE_REFUSAL}d\n"
        );
        let mut out = String::new();
        push_with_reports(
            &mut out,
            &body,
            [
                (UNIX_SOCKET_REFUSAL, UNIX_SOCKET_REPORT),
                (NETWORK_SERVICE_REFUSAL, NETWORK_SERVICE_REPORT),
            ],
        );
        assert_eq!(
            out,
            format!(
                "a\n{NETWORK_SERVICE_REPORT}b\n{UNIX_SOCKET_REPORT}c\n{NETWORK_SERVICE_REPORT}d\n"
            )
        );
    }

    /// Every rendered profile, by posture and strictness, for checks that
    /// hold in all of them.
    fn every_rendered_profile() -> Vec<(String, String)> {
        let command_line_tools = AppleDeveloper {
            dir: Path::new(COMMAND_LINE_TOOLS),
            build_tools: true,
        };
        let root = tempfile::tempdir().unwrap();
        let xcode_dir = xcode_developer_dir(root.path());
        let compilers = AppleDeveloper {
            dir: &xcode_dir,
            build_tools: false,
        };
        let build_tools = AppleDeveloper {
            dir: &xcode_dir,
            build_tools: true,
        };
        let mut profiles = Vec::with_capacity(16);
        for strict in [false, true] {
            for (label, p) in [
                ("enforce", render_profile(&spec(), strict).unwrap()),
                (
                    "build-cache isolation",
                    render_profile_with_isolation(&spec(), strict, true).unwrap(),
                ),
                (
                    "Command Line Tools",
                    render_profile_with_toolchain(&spec(), strict, false, Some(command_line_tools))
                        .unwrap(),
                ),
                (
                    "Swift inspection with Xcode",
                    render_profile_with_toolchain(&spec(), strict, true, Some(compilers)).unwrap(),
                ),
                (
                    "lifecycle with Xcode",
                    render_profile_with_toolchain(&spec(), strict, false, Some(build_tools))
                        .unwrap(),
                ),
                ("log-only", render_logonly_profile(&spec(), strict).unwrap()),
                (
                    "log-only lifecycle with Xcode",
                    render_logonly_profile_with_toolchain(
                        &spec(),
                        strict,
                        false,
                        Some(build_tools),
                    )
                    .unwrap(),
                ),
            ] {
                profiles.push((format!("{label} strict={strict}"), p));
            }
        }
        profiles
    }

    /// The rules after `profile`'s last bundled-service refusal that could
    /// allow a Mach lookup, written back as SBPL, or `None` when the profile
    /// has no refusal.
    fn mach_allows_after_the_refusal(profile: &str) -> Option<Vec<String>> {
        let forms = read_forms(profile);
        let refusal = forms.iter().rposition(|form| {
            render(form) == "(deny mach-lookup (xpc-service-name-prefix \"\"))"
        })?;
        Some(
            forms[refusal + 1..]
                .iter()
                .filter(|form| {
                    let Form::List(items) = form else {
                        return false;
                    };
                    matches!(items.first(), Some(Form::Symbol(action)) if action == "allow")
                        && items[1..].iter().any(|item| {
                            matches!(item, Form::Symbol(operation)
                                if operation.starts_with("mach") || operation == "default")
                        })
                })
                .map(render)
                .collect(),
        )
    }

    #[test]
    fn every_posture_ends_its_mach_rules_with_the_bundled_service_refusal() {
        assert_eq!(
            mach_allows_after_the_refusal(
                "(deny mach-lookup (xpc-service-name-prefix \"\"))\n\
                 (allow (with report) mach-lookup (global-name \"x\"))\n"
            ),
            Some(vec![
                "(allow (with report) mach-lookup (global-name \"x\"))".to_owned()
            ]),
            "the check misses a later allow"
        );
        for (label, p) in every_rendered_profile() {
            assert_eq!(
                read_forms(&p).last().map(render).as_deref(),
                Some("(deny mach-lookup (xpc-service-name-prefix \"\"))"),
                "{label} doesn't end with the bundled-service refusal: {p}"
            );
            let later = mach_allows_after_the_refusal(&p)
                .unwrap_or_else(|| panic!("{label} lets scripts start bundled XPC services: {p}"));
            assert!(
                later.is_empty(),
                "{label} allows global names after refusing bundled XPC services, which \
                 allows a script's own service of that name: {later:?}"
            );
        }
    }

    /// Whether `form` is an `allow` rule with an XPC service filter anywhere
    /// in it.
    fn allows_an_xpc_service(form: &Form) -> bool {
        fn names_an_xpc_service(form: &Form) -> bool {
            let Form::List(items) = form else {
                return false;
            };
            matches!(items.first(), Some(Form::Symbol(kind)) if kind.starts_with("xpc-service-name"))
                || items.iter().any(names_an_xpc_service)
        }
        matches!(form, Form::List(items)
            if matches!(items.first(), Some(Form::Symbol(action)) if action == "allow")
                && items.iter().any(names_an_xpc_service))
    }

    #[test]
    fn no_profile_allows_an_xpc_service_back_by_name() {
        assert!(
            read_forms(
                "(allow mach-lookup\n  (xpc-service-name \"com.apple.MTLCompilerService\"))"
            )
            .iter()
            .any(allows_an_xpc_service),
            "the check misses a carve-out"
        );
        for (label, p) in every_rendered_profile() {
            let carve_outs: Vec<String> = read_forms(&p)
                .iter()
                .filter(|form| allows_an_xpc_service(form))
                .map(render)
                .collect();
            assert!(
                carve_outs.is_empty(),
                "{label} allows XPC services back, which a package's own app can bundle \
                 under the same names: {carve_outs:?}"
            );
        }
    }

    /// The services strict mode refuses although Apple's profiles don't gate
    /// them on network access, pinned apart from the rule's own list.
    const FETCHERS_APPLE_DOES_NOT_GATE: [&str; 4] = [
        "com.apple.trustd",
        "com.apple.trustd.agent",
        "com.apple.geod",
        "com.apple.Safari.SafeBrowsing.Service",
    ];

    #[test]
    fn strict_mode_refuses_the_fetchers_apple_does_not_gate_on_network_access() {
        for name in FETCHERS_APPLE_DOES_NOT_GATE {
            assert!(
                NETWORK_SERVICE_REFUSAL.contains(&format!("(global-name \"{name}\")")),
                "strict mode no longer refuses {name}"
            );
        }
    }

    #[test]
    fn every_posture_including_log_only_denies_broker_ports_mach_services_and_network_bypass_services()
     {
        for (label, profile) in [
            ("default", render_profile(&spec(), false).unwrap()),
            ("strict", render_profile(&spec(), true).unwrap()),
            ("log-only", render_logonly_profile(&spec(), false).unwrap()),
            (
                "strict log-only",
                render_logonly_profile(&spec(), true).unwrap(),
            ),
        ] {
            let outbound_pos = profile
                .find("(deny network-outbound\n  (remote ip \"*:23552\")\n")
                .unwrap_or_else(|| panic!("{label}: missing broker outbound port-block deny"));
            let bind_pos = profile
                .find("(deny network-bind\n  (local ip \"*:23552\")\n")
                .unwrap_or_else(|| panic!("{label}: missing broker bind port-block deny"));
            if let Some(allow_pos) = profile.rfind("(allow network") {
                assert!(
                    outbound_pos > allow_pos && bind_pos > allow_pos,
                    "{label}: broker port-block denies must come after every network allow"
                );
            }
            for port in lpm_broker_protocol::PORT_BLOCK_START..=lpm_broker_protocol::PORT_BLOCK_END
            {
                assert!(
                    profile.contains(&format!("(remote ip \"*:{port}\")")),
                    "{label}: missing remote deny for port {port}"
                );
                assert!(
                    profile.contains(&format!("(local ip \"*:{port}\")")),
                    "{label}: missing local bind deny for port {port}"
                );
            }
            for svc in [
                lpm_broker_protocol::AGENT_MACH_SERVICE,
                lpm_broker_protocol::AGENT_MANAGE_MACH_SERVICE,
            ] {
                assert!(
                    profile.contains(&format!("(global-name \"{svc}\")")),
                    "{label}: missing broker Mach service deny for {svc}"
                );
            }
            assert!(
                profile.contains(BROKER_NETWORK_BYPASS_SERVICE_REFUSAL),
                "{label}: missing always-enforced network-bypass service refusal"
            );
            for svc in BROKER_NETWORK_BYPASS_SERVICES {
                assert!(
                    !profile.contains(&format!(
                        "(allow (with report) mach-lookup\n  (global-name \"{svc}\")"
                    )),
                    "{label}: {svc} must stay denied in log-only"
                );
            }
        }
    }

    #[test]
    fn the_default_posture_leaves_the_network_services_to_its_network_allow() {
        let p = render_profile(&spec(), false).unwrap();
        for service in STRICT_NETWORK_SERVICES {
            assert!(!p.contains(&format!("\"{service}\"")), "{service}: {p}");
        }
    }

    #[test]
    fn strict_log_only_reports_the_network_services_instead_of_refusing_them() {
        let p = render_logonly_profile(&spec(), true).unwrap();
        assert!(!p.contains(NETWORK_SERVICE_REFUSAL), "{p}");
        assert!(p.contains(NETWORK_SERVICE_REPORT), "{p}");
    }

    #[test]
    fn approved_sockets_and_own_directories_add_nothing_under_strict_mode() {
        let (_dir, socket) = approved_fixture();
        let mut spec = spec();
        spec.unix_socket_connect_allow = vec![socket];
        let p = render_profile(&spec, true).unwrap();
        assert!(
            !p.contains("unix-socket"),
            "strict refuses every socket already: {p}"
        );
    }

    #[test]
    fn profile_reads_dependency_subpaths_but_not_project_state() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(
            p.contains("(subpath \"/home/u/proj/.lpm/wrappers\")"),
            "the isolated layout's packages must be readable: {p}"
        );
        assert!(
            !p.contains("(subpath \"/home/u/proj/.lpm\")"),
            "LPM's own project state must stay out of reach: {p}"
        );
    }

    #[test]
    fn dependency_scripts_cannot_write_the_project_git_hooks() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(!p.contains("/home/u/proj/.husky"), "{p}");
    }

    #[test]
    fn a_hoisted_prisma_client_writes_only_its_generated_client_beside_it() {
        let mut prisma = spec();
        prisma.package_name = "@prisma/client".into();
        prisma.package_dir = PathBuf::from("/home/u/proj/node_modules/@prisma/client");
        let profile = render_profile(&prisma, false).unwrap();
        let writes = write_section(&profile);

        assert!(writes.contains("(subpath \"/home/u/proj/node_modules/.prisma\")"));
        assert!(
            !writes.contains("(subpath \"/home/u/proj/node_modules\")"),
            "a hoisted package could rewrite bin shims and other packages: {writes}"
        );
    }

    #[test]
    fn other_hoisted_packages_write_nothing_beside_themselves() {
        let mut hoisted = spec();
        hoisted.package_name = "esbuild".into();
        hoisted.package_dir = PathBuf::from("/home/u/proj/node_modules/esbuild");
        let profile = render_profile(&hoisted, false).unwrap();
        let writes = write_section(&profile);

        assert!(writes.contains("(subpath \"/home/u/proj/node_modules/esbuild\")"));
        assert_eq!(
            writes.matches("/home/u/proj/node_modules").count(),
            1,
            "{writes}"
        );
    }

    fn write_section(profile: &str) -> &str {
        profile
            .split("(allow file-write*\n")
            .nth(1)
            .unwrap()
            .split("\n)\n")
            .next()
            .unwrap()
    }

    #[test]
    fn scripts_write_only_their_own_package_layout_in_project_state() {
        let store_package = render_profile(&spec(), false).unwrap();
        assert!(!write_section(&store_package).contains("/home/u/proj/.lpm"));

        let mut wrapped = spec();
        wrapped.package_dir =
            PathBuf::from("/home/u/proj/.lpm/wrappers/prisma@5.22.0/node_modules/prisma");
        let profile = render_profile(&wrapped, false).unwrap();
        let writes = write_section(&profile);
        assert!(writes.contains("(subpath \"/home/u/proj/.lpm/wrappers/prisma@5.22.0\")"));
        assert!(!writes.contains("(subpath \"/home/u/proj/.lpm/wrappers\")"));
        assert!(!writes.contains("/home/u/proj/.lpm/hoisted"));
    }

    #[test]
    fn profile_contains_home_cache_paths() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(p.contains("/home/u/.cache"));
        assert!(p.contains("/home/u/.node-gyp"));
        assert!(p.contains("/home/u/.npm"));
        assert!(p.contains("/home/u/.nvm/versions"));
    }

    #[test]
    fn profile_allows_apple_silicon_homebrew_runtime_dependencies_without_broad_opt_access() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(p.contains("(subpath \"/opt/homebrew/Cellar\")"));
        assert!(p.contains("(subpath \"/opt/homebrew/opt\")"));
        assert!(p.contains("(subpath \"/opt/homebrew/bin\")"));
        assert!(p.contains("(regex #\"^/opt/homebrew/etc/openssl(@[0-9.]+)?(/|$)\")"));
        assert!(p.contains("(subpath \"/opt/homebrew/etc/ca-certificates\")"));
        assert!(!p.contains("(subpath \"/opt/homebrew\")\n"));
        assert!(!p.contains("(subpath \"/opt/homebrew/etc\")\n"));
    }

    #[test]
    fn profile_allows_narrow_macos_tool_caches_only_for_matching_packages() {
        let unrelated = render_profile(&spec(), false).unwrap();
        assert!(!unrelated.contains("/home/u/Library/Caches/electron"));
        assert!(!unrelated.contains("/home/u/Library/Caches/Cypress"));
        assert!(!unrelated.contains("/home/u/Library/Caches/ms-playwright"));
        assert!(!unrelated.contains("(subpath \"/home/u/Library/Caches\")"));

        for (pkg, expected) in [
            ("electron", "/home/u/Library/Caches/electron"),
            ("cypress", "/home/u/Library/Caches/Cypress"),
            ("playwright-core", "/home/u/Library/Caches/ms-playwright"),
        ] {
            let mut s = spec();
            s.package_name = pkg.into();
            let p = render_profile(&s, false).unwrap();
            assert!(p.contains(expected), "{pkg} should get {expected}:\n{p}");
            assert!(!p.contains("(subpath \"/home/u/Library/Caches\")"));

            let isolated = render_profile_with_isolation(&s, false, true).unwrap();
            assert!(!isolated.contains(expected));
        }

        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            let target = dir.path().join("external-caches");
            std::fs::create_dir_all(home.join("Library")).unwrap();
            std::fs::create_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&target, home.join("Library/Caches")).unwrap();

            let mut s = spec();
            s.package_name = "electron".into();
            s.home_dir = home;
            let p = render_profile(&s, false).unwrap();
            assert!(!p.contains("Library/Caches/electron"));
        }
    }

    #[test]
    fn profile_allows_narrow_gyp_target_scratch_dir_without_opening_link_root() {
        for store_version in ["v2", "v3"] {
            let dir = tempfile::tempdir().unwrap();
            let store_root = dir.path().join("store");
            let links = store_root.join(store_version).join("links");
            let pkg_key = links.join("node-pty@1.1.0+aaaa");
            let pkg_dir = pkg_key.join("node_modules").join("node-pty");
            let dep_key = links.join("node-addon-api@7.1.1+bbbb");
            let dep_dir = dep_key.join("node_modules").join("node-addon-api");
            let proj = dir.path().join("proj");
            let home = dir.path().join("home");
            let tmp = dir.path().join("tmp");
            for d in [&pkg_dir, &dep_dir, &proj, &home, &tmp] {
                std::fs::create_dir_all(d).unwrap();
            }
            std::fs::write(pkg_dir.join("binding.gyp"), "{}").unwrap();
            std::fs::write(dep_dir.join("node_addon_api.gyp"), "{}").unwrap();

            let mut s = spec();
            s.store_root = store_root;
            s.package_dir = pkg_dir;
            s.project_dir = proj;
            s.home_dir = home;
            s.tmpdir = tmp;
            s.dependency_read_dirs = vec![dep_dir];

            let p = render_profile_with_isolation(&s, true, true).unwrap();
            let canon_pkg_key = std::fs::canonicalize(&pkg_key).unwrap();
            let expected_scratch = canon_pkg_key.join("node-addon-api@7.1.1+bbbb");
            assert!(
                p.contains(&format!("(subpath \"{}\")", expected_scratch.display())),
                "store {store_version} narrow gyp target scratch dir must be writable:\n{p}"
            );
            assert!(
                !p.contains(&format!("(subpath \"{}\")\n", canon_pkg_key.display())),
                "link entry root must not be broadly writable:\n{p}"
            );
        }
    }

    #[test]
    fn profile_grants_only_the_supplied_temporary_directory() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(!p.contains("(subpath \"/tmp\")"));
        assert!(p.contains("/var/folders/xx/T"));
    }

    #[test]
    fn profile_allows_network_under_default_mode() {
        // Network denial is opt-in. Default mode
        // (`deny_outbound_network = false`) emits `(allow network*)`
        // and permits outbound network from the lifecycle script. A
        // regression that drops the line under default mode would
        // break sharp / prisma / puppeteer / `@lpm-registry/cli` and
        // every other legitimate install-time downloader.
        let p = render_profile(&spec(), false).unwrap();
        assert!(
            p.contains("(allow network*)"),
            "default mode must emit `(allow network*)` so install-time \
             downloads work: {p}"
        );
    }

    #[test]
    fn profile_denies_network_under_strict_mode() {
        // Strict path: `deny_outbound_network = true` drops the
        // `(allow network*)` line so the opening `(deny default)`
        // covers every socket / bind / connect. No loopback
        // exemption. A regression that re-adds `(allow network*)`
        // when strict is engaged would silently break the strict
        // contract; this test catches it.
        let p = render_profile(&spec(), true).unwrap();
        assert!(
            !p.contains("(allow network"),
            "strict mode (`deny_outbound_network=true`) must NOT \
             contain any `(allow network*)` or narrower \
             `(allow network ...)` form: {p}"
        );
    }

    /// Makes an Xcode-shaped bundle under `root` and returns its developer
    /// directory, resolved.
    fn xcode_developer_dir(root: &Path) -> PathBuf {
        let developer = root.join("Selected Xcode.app/Contents/Developer");
        std::fs::create_dir_all(&developer).unwrap();
        developer.canonicalize().unwrap()
    }

    /// The rules in `profile`'s first block of `kind` rules.
    fn rules_of<'a>(profile: &'a str, kind: &str) -> &'a str {
        profile
            .split(&format!("(allow {kind}\n"))
            .nth(1)
            .and_then(|rest| rest.split("\n)\n").next())
            .unwrap_or_else(|| panic!("no {kind} block: {profile}"))
    }

    fn exec_allows(profile: &str) -> Vec<&str> {
        profile
            .lines()
            .filter(|line| line.starts_with("(allow process-exec"))
            .collect()
    }

    #[test]
    fn a_selected_xcodes_build_tools_read_its_bundle_and_run_from_its_developer_directory() {
        let root = tempfile::tempdir().unwrap();
        let developer = xcode_developer_dir(root.path());
        let bundle = developer.parent().unwrap().parent().unwrap();
        let apple = AppleDeveloper {
            dir: &developer,
            build_tools: true,
        };
        for (label, profile) in [
            (
                "enforce",
                render_profile_with_toolchain(&spec(), true, false, Some(apple)).unwrap(),
            ),
            (
                "log-only",
                render_logonly_profile_with_toolchain(&spec(), true, false, Some(apple)).unwrap(),
            ),
        ] {
            let exception = format!("(allow process-exec (subpath \"{}\"))", developer.display());
            assert_eq!(
                exec_allows(&profile),
                [exception.as_str()],
                "{label}: {profile}"
            );
            assert!(
                profile.find("(deny process-exec").unwrap() < profile.find(&exception).unwrap(),
                "{label}: the developer directory must be allowed after /Applications is refused"
            );
            assert!(
                rules_of(&profile, "file-read*")
                    .contains(&format!("(subpath \"{}\")", bundle.display())),
                "{label}: xcodebuild reads frameworks and plug-ins across the bundle: {profile}"
            );
            assert!(!rules_of(&profile, "file-write*").contains(&bundle.display().to_string()));
            assert!(!profile.contains("(allow process-exec (subpath \"/Applications\"))"));
        }
    }

    #[test]
    fn swift_inspection_with_xcode_runs_only_its_compilers() {
        let root = tempfile::tempdir().unwrap();
        let developer = xcode_developer_dir(root.path());
        let bundle = developer.parent().unwrap().parent().unwrap();
        let apple = AppleDeveloper {
            dir: &developer,
            build_tools: false,
        };
        let profile = render_profile_with_toolchain(&spec(), true, true, Some(apple)).unwrap();
        let toolchains = format!(
            "(allow process-exec (subpath \"{}\"))",
            developer.join("Toolchains").display()
        );
        assert_eq!(exec_allows(&profile), [toolchains.as_str()], "{profile}");
        let reads = rules_of(&profile, "file-read*");
        assert!(reads.contains(&format!("(subpath \"{}\")", developer.display())));
        assert!(reads.contains(&format!(
            "(subpath \"{}\")",
            bundle.join("Contents/SharedFrameworks").display()
        )));
        assert!(
            !reads.contains(&format!("(subpath \"{}\")", bundle.display())),
            "Swift inspection reads only what the compilers need: {profile}"
        );
    }

    #[test]
    fn the_command_line_tools_add_only_their_compilers_directory() {
        let apple = AppleDeveloper {
            dir: Path::new(COMMAND_LINE_TOOLS),
            build_tools: true,
        };
        let profile = render_profile_with_toolchain(&spec(), false, false, Some(apple)).unwrap();
        assert_eq!(
            exec_allows(&profile),
            ["(allow process-exec (subpath \"/Library/Developer/CommandLineTools/usr/bin\"))"]
        );
        assert_eq!(
            profile
                .matches("(subpath \"/Library/Developer/CommandLineTools\")")
                .count(),
            1,
            "{profile}"
        );
    }

    #[test]
    fn toolchain_exception_rejects_arbitrary_application_directories() {
        let root = tempfile::tempdir().unwrap();
        let lookalike = root.path().join("tools/Contents/Developer");
        std::fs::create_dir_all(&lookalike).unwrap();
        for dir in [
            Path::new("/Applications/Other.app"),
            Path::new("/Contents/Developer"),
            lookalike.as_path(),
        ] {
            let apple = AppleDeveloper {
                dir,
                build_tools: true,
            };
            assert!(
                render_profile_with_toolchain(&spec(), true, true, Some(apple)).is_err(),
                "{} granted",
                dir.display()
            );
        }
    }

    #[test]
    fn build_cache_profile_omits_project_and_home_cache_writes() {
        let s = spec();
        let profile = render_profile_with_isolation(&s, true, true).unwrap();
        let write_section = profile
            .split("(allow file-write*\n")
            .nth(1)
            .unwrap()
            .split("\n)\n")
            .next()
            .unwrap();

        assert!(write_section.contains("/lpm-store/prisma@5.22.0"));
        assert!(write_section.contains("/var/folders/xx/T"));
        assert!(!write_section.contains(".husky"));
        assert!(!write_section.contains(".node-gyp"));
        assert!(!write_section.contains("node_modules"));
    }

    #[test]
    fn scripts_cannot_reach_the_pasteboard() {
        let p = render_profile(&spec(), false).unwrap();
        let allow = p
            .find("(allow mach-lookup)\n")
            .expect("Mach lookups are allowed");
        let deny = p
            .find("(deny mach-lookup (global-name \"com.apple.pasteboard.1\"))")
            .expect("the pasteboard server is denied");
        assert!(
            deny > allow,
            "Seatbelt applies the last matching rule, so the deny must follow the allow"
        );
    }

    #[test]
    fn scripts_cannot_reach_the_keychain_services() {
        let p = render_profile(&spec(), false).unwrap();
        let allow = p
            .find("(allow mach-lookup)\n")
            .expect("Mach lookups are allowed");
        for service in [
            "com.apple.securityd.xpc",
            "com.apple.securityd.general",
            "com.apple.security.kcsharing",
            "com.apple.security.octagon",
            "com.apple.securityd.ckks",
            "com.apple.securityd.sos",
            "com.apple.security.escrow-update",
            "com.apple.securityd.aps",
            "com.apple.securityd.systemkeychain",
            "dev.lpm.sandbox.lifecycle",
        ] {
            let deny = p
                .find(&format!("(global-name \"{service}\")"))
                .unwrap_or_else(|| panic!("{service} must be denied"));
            assert!(
                deny > allow,
                "Seatbelt applies the last matching rule, so the {service} deny must follow the allow"
            );
        }
        for service in ["com.apple.trustd", "com.apple.SecurityServer"] {
            assert!(
                !p.contains(service),
                "{service} must stay reachable: HTTPS clients verify certificates and list the system roots through it"
            );
        }
        assert!(
            !p.contains("dev.lpm.sandbox.lifecycle.member"),
            "the mark's sibling stays allowed, which no deny-by-default profile does"
        );
    }

    #[test]
    fn profile_allows_process_and_signal_primitives() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(
            p.contains("(allow process*)"),
            "need process fork+exec+info: {p}"
        );
        assert!(p.contains("(allow signal (target same-sandbox))"));
        assert!(
            !p.contains("(allow signal)"),
            "signals must not reach other processes: {p}"
        );
        assert!(p.contains("(allow mach-lookup)"));
        assert!(p.contains("(allow sysctl-read)"));
        assert!(p.contains("(allow iokit-open)"));
    }

    #[test]
    fn profile_does_not_allow_ssh_aws_or_keychains() {
        let p = render_profile(&spec(), false).unwrap();
        // The secret-deny block legitimately mentions
        // `.ssh` and `.aws` as project-rooted subpaths — those are
        // DENY rules and exactly what we want. The check below
        // scopes the assertion to the ALLOW blocks: any allow
        // rule mentioning `.ssh` / `.aws` / Keychains would be a
        // security regression.
        let allow_section = extract_allow_blocks(&p);
        assert!(
            !allow_section.contains("/.ssh"),
            "ssh must never appear in an allow rule: {p}"
        );
        assert!(
            !allow_section.contains("/.aws"),
            "aws must never appear in an allow rule: {p}"
        );
        assert!(
            !allow_section.contains("(subpath \"/Library/Keychains\")"),
            "system keychain must never be allowed: {p}"
        );
        // `~/Library/Keychains/` lives under the user's home dir and
        // is NOT under the `/Library/Preferences` + `/Library/Developer`
        // subpaths we allow — deny-default covers it. Assert the
        // narrower `/Library` top-level allow didn't sneak in.
        assert!(
            !p.contains("(subpath \"/Library\")\n"),
            "broad /Library allow must not be present (only narrow subpaths): {p}"
        );
    }

    /// Concatenate the bodies of every `(allow ... )` block in the
    /// profile. Used by allow-only path assertions that must NOT
    /// be confused by deny-block mentions of the same path
    /// (the secret deny block legitimately references
    /// `.ssh`, `.aws`, etc. as project-rooted denies).
    fn extract_allow_blocks(profile: &str) -> String {
        let mut out = String::new();
        let mut tail = profile;
        while let Some(idx) = tail.find("(allow ") {
            tail = &tail[idx..];
            // Find the closing `)` at column 0 (the `\n)\n` form
            // used by every multiline allow block) or the end of
            // the single-line rule.
            if let Some(end) = tail.find("\n)\n") {
                out.push_str(&tail[..end + 3]);
                tail = &tail[end + 3..];
            } else if let Some(eol) = tail.find('\n') {
                // Single-line rule like `(allow process*)`.
                out.push_str(&tail[..eol]);
                tail = &tail[eol..];
            } else {
                out.push_str(tail);
                break;
            }
        }
        out
    }

    #[test]
    fn profile_includes_extra_write_dirs_verbatim() {
        let mut s = spec();
        s.extra_write_dirs = vec![
            PathBuf::from("/home/u/proj/build-output"),
            PathBuf::from("/home/u/.cache/ms-playwright"),
        ];
        let p = render_profile(&s, false).unwrap();
        assert!(p.contains("/home/u/proj/build-output"));
        assert!(p.contains("/home/u/.cache/ms-playwright"));
    }

    #[test]
    fn profile_rejects_relative_extra_write_dirs_at_render_time() {
        let mut s = spec();
        s.extra_write_dirs = vec![PathBuf::from("relative/path")];
        match render_profile(&s, false) {
            Err(SandboxError::ProfileRenderFailed { reason }) => {
                assert!(reason.contains("extra_write_dirs[0]"));
                assert!(reason.contains("absolute"));
            }
            other => panic!("expected ProfileRenderFailed, got {other:?}"),
        }
    }

    #[test]
    fn scheme_quote_strict_escapes_quotes_and_backslashes() {
        let q = |s: &str| scheme_quote_strict(s, "test").unwrap();
        assert_eq!(q(r#"simple"#), r#""simple""#);
        assert_eq!(q(r#"has"quote"#), r#""has\"quote""#);
        assert_eq!(q(r"has\slash"), r#""has\\slash""#);
        assert_eq!(q(r#"both"and\slash"#), r#""both\"and\\slash""#);
    }

    #[test]
    fn scheme_quote_strict_handles_unicode() {
        assert_eq!(scheme_quote_strict("café", "test").unwrap(), r#""café""#);
    }

    #[test]
    fn scheme_quote_strict_rejects_embedded_newline() {
        // Headline SBPL-injection vector: a sandboxWriteDirs entry
        // like `/tmp/")(allow file-read* (subpath \"/Users\")(deny default)\n//`
        // carries a literal LF that would otherwise sit inside the
        // rendered string. Strict refusal here makes the render
        // fail loud before sandbox-exec ever sees the bytes.
        let payload = "/tmp/\")(allow file-read* (subpath \"/Users\")\n//";
        let err = scheme_quote_strict(payload, "extra_write_dirs[0]")
            .expect_err("must refuse embedded LF");
        match err {
            SandboxError::ProfileRenderFailed { reason } => {
                assert!(reason.contains("extra_write_dirs[0]"), "got: {reason}");
                assert!(reason.contains("U+000A"), "got: {reason}");
            }
            other => panic!("expected ProfileRenderFailed, got {other:?}"),
        }
    }

    #[test]
    fn scheme_quote_strict_rejects_tab_cr_nul_and_c1_controls() {
        for bad in &["a\tb", "a\rb", "a\0b", "a\u{0085}b", "a\u{009F}b"] {
            scheme_quote_strict(bad, "test").expect_err(&format!("must refuse {bad:?}"));
        }
    }

    #[test]
    fn scheme_quote_strict_passes_through_scheme_punctuation_inside_paths() {
        // Parens / semicolons / apostrophes / backticks are legitimate
        // path content on macOS (e.g. `/Users/x/code (work)/'thing'`).
        // The strict gate must not refuse them — only control bytes.
        let q = scheme_quote_strict("/Users/x/code (work)/'thing'`", "project_dir").expect("ok");
        assert!(q.starts_with('"') && q.ends_with('"'));
        assert!(q.contains("(work)"));
        assert!(q.contains("'thing'"));
        assert!(q.contains('`'));
    }

    #[test]
    fn profile_denies_high_risk_process_exec_targets() {
        let p = render_profile(&spec(), false).unwrap();
        // M22: narrow process-exec denies for AppleScript automation,
        // Keychain CLI, privilege boundaries, GUI app launching, and
        // the signing oracle. The deny clause must follow the
        // `(allow process*)` wildcard so SBPL last-match-wins
        // overrides for these specific binaries.
        let allow_idx = p.find("(allow process*)").expect("allow process* present");
        let deny_idx = p
            .find("(deny process-exec")
            .expect("narrow deny process-exec block present");
        assert!(
            deny_idx > allow_idx,
            "(deny process-exec ...) must come AFTER (allow process*) under last-match-wins: {p}"
        );
        for needed in &[
            "/usr/bin/osascript",
            "/usr/bin/security",
            "/usr/bin/sudo",
            "/usr/bin/su",
            "/usr/bin/open",
            "/usr/bin/codesign",
            "/usr/sbin/installer",
            "/usr/libexec/installer-core",
            "/usr/bin/pluginkit",
            "/usr/bin/shortcuts",
            "/Applications",
        ] {
            assert!(
                p.contains(needed),
                "expected narrow process-exec deny for {needed}: {p}",
            );
        }
    }

    #[test]
    fn profile_forbidden_path_probe_is_denied_under_deny_default() {
        // `cat ~/.ssh/id_rsa`: the path is never in the allow list,
        // and the profile begins with (deny default), so Seatbelt
        // blocks the read. This test asserts the profile's structural
        // shape — the integration
        // test under tests/seatbelt_integration.rs actually shells
        // out to sandbox-exec to confirm runtime behavior.
        //
        // The secret-deny block additionally names `.ssh`
        // as a project-rooted DENY (defense-in-depth for the
        // `<project>/.ssh` case); the assertion below scopes to the
        // allow section to confirm no ALLOW rule covers `.ssh`.
        let p = render_profile(&spec(), false).unwrap();
        assert!(p.contains("(deny default)"));
        let allow_section = extract_allow_blocks(&p);
        assert!(
            !allow_section.contains(".ssh"),
            "no allow rule may cover .ssh: {p}"
        );
    }

    #[test]
    fn logonly_profile_starts_with_permissive_report_fallback() {
        // `(allow (with report) default)` is the FIRST rule so every
        // operation matches as a baseline; Enforce rules later in the
        // profile override to silent allows where they apply. Pin the
        // ordering invariant since the semantic depends on it.
        let p = render_logonly_profile(&spec(), false).unwrap();
        assert!(
            p.starts_with("(version 1)\n(allow (with report) default)\n"),
            "LogOnly profile must open with the permissive+report fallback: {p}"
        );
    }

    #[test]
    fn logonly_profile_has_no_deny_default() {
        // `(deny default)` would short-circuit the permissive
        // fallback — LogOnly would become Enforce. Ensure the
        // Enforce header is stripped.
        let p = render_logonly_profile(&spec(), false).unwrap();
        assert!(
            !p.contains("(deny default)"),
            "LogOnly profile must NOT contain (deny default): {p}"
        );
    }

    #[test]
    fn logonly_profile_preserves_enforce_allow_rules() {
        // The Enforce allow lists (file-read*, file-write*, process*,
        // mach-lookup, etc.) still appear. Under SBPL last-match-wins
        // semantics, these override the permissive fallback for their
        // covered paths — operations matching Enforce rules are silent
        // allows, identical to Enforce behavior.
        //
        // Under default mode the Enforce profile emits `(allow
        // network*)` (network allowed); the LogOnly profile inherits
        // the same body, so the rule shows up here too. The mirror
        // test below pins the strict-mode case.
        let p = render_logonly_profile(&spec(), false).unwrap();
        assert!(p.contains("(allow file-read*"));
        assert!(p.contains("(allow file-write*"));
        assert!(
            p.contains("(allow network*)"),
            "default mode — LogOnly inherits Enforce body which \
             contains `(allow network*)`: {p}"
        );
        assert!(p.contains("(allow process*)"));
        assert!(p.contains("(allow mach-lookup)"));
    }

    #[test]
    fn logonly_profile_under_strict_mode_omits_network_allow() {
        // Mirror of `profile_denies_network_under_strict_mode` for
        // the LogOnly path. The Enforce body that LogOnly inherits
        // drops `(allow network*)` when `deny_outbound_network =
        // true`. A regression that re-adds it would silently break
        // the strict contract on the diagnostic LogOnly mode.
        let p = render_logonly_profile(&spec(), true).unwrap();
        assert!(
            !p.contains("(allow network"),
            "strict mode LogOnly profile must NOT contain any \
             `(allow network*)` or narrower `(allow network ...)` \
             form: {p}"
        );
    }

    #[test]
    fn logonly_profile_package_dir_and_writable_paths_match_enforce() {
        // Everything Enforce lists is still present in either posture; only
        // the header and the network refusal log-only reports differ.
        for (strict, refusal, report) in [
            (false, UNIX_SOCKET_REFUSAL, UNIX_SOCKET_REPORT),
            (true, NETWORK_SERVICE_REFUSAL, NETWORK_SERVICE_REPORT),
        ] {
            let enforce = render_profile(&spec(), strict).unwrap();
            let logonly = render_logonly_profile(&spec(), strict).unwrap();
            assert!(logonly.contains("/lpm-store/prisma@5.22.0"));
            assert!(logonly.contains("/home/u/proj/node_modules"));
            assert!(logonly.contains("/home/u/.cache"));
            assert!(enforce.contains(refusal), "strict={strict}: {enforce}");
            let enforce_after_header = enforce
                .strip_prefix("(version 1)\n(deny default)\n")
                .unwrap()
                .replacen(refusal, report, 1);
            let logonly_after_header = logonly
                .strip_prefix("(version 1)\n(allow (with report) default)\n")
                .unwrap();
            assert_eq!(
                enforce_after_header, logonly_after_header,
                "strict={strict}"
            );
        }
    }

    #[test]
    fn canonicalize_passes_through_nonexistent_paths() {
        // Unit-test specs use synthetic paths (`/lpm-store/prisma@…`,
        // `/home/u/proj`) that don't exist on the host. The canonical
        // form falls back to the original path so render_profile() is
        // testable without staging real dirs. Pin this so a future
        // tightening of `canonicalize_or_passthrough` that fails on
        // NotFound (rather than only on real I/O errors) is caught.
        let p = render_profile(&spec(), false).unwrap();
        assert!(p.contains("/lpm-store/prisma@5.22.0"));
        assert!(p.contains("/home/u/proj"));
    }

    #[test]
    fn canonicalize_resolves_symlink_in_base_path_to_enforcement_form() {
        // Regression for the symlink-resolution contract: the
        // rendered rule must match the form the kernel uses at
        // enforcement time. We stage a real symlink (`link -> target`)
        // inside a tempdir and pass `link` as `spec.tmpdir`; the
        // rendered profile must contain the resolved `target`, NOT
        // the `link` path. This is the same shape as the
        // `/var/folders/…` → `/private/var/folders/…` resolution
        // that the production code path relies on every install.
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real-tmpdir");
        std::fs::create_dir(&target).unwrap();
        let link = tmp.path().join("link-tmpdir");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        // Canonicalize the target up front so we compare against the
        // form `std::fs::canonicalize` actually produces (on macOS
        // the tempdir itself lives under `/var/folders/...` which
        // resolves to `/private/var/folders/...`).
        let canonical_target = std::fs::canonicalize(&target).unwrap();

        let mut s = spec();
        s.tmpdir = link.clone();

        let p = render_profile(&s, false).unwrap();
        assert!(
            p.contains(canonical_target.to_str().unwrap()),
            "rendered profile must contain the resolved tmpdir target \
             {canonical_target:?} — kernel enforces against the resolved \
             form, so a rule spelled with the un-resolved symlink path \
             would silently mis-match: {p}"
        );
        assert!(
            !p.contains(link.to_str().unwrap()),
            "rendered profile must NOT contain the un-resolved symlink \
             path {link:?} — it would never match at enforcement time \
             and produces silent denials: {p}"
        );
    }

    #[test]
    fn canonicalize_fails_loud_on_io_error_for_base_path() {
        // A base path whose canonicalize fails with a *non-NotFound*
        // error (EACCES on a parent component, EIO from a flaky NFS
        // mount, ELOOP) must produce a `ProfileRenderFailed` error
        // rather than silently passing through to a wrong-form rule.
        //
        // We stage this with a symlink loop: `loop_a -> loop_b ->
        // loop_a`. `canonicalize` returns `ErrorKind::FilesystemLoop`
        // (or `Other` on older stdlib), which is neither `Ok` nor
        // `NotFound`. The earlier `unwrap_or_else(|_| ...)` would
        // have silently returned the loop path and rendered a
        // profile that the kernel can't match against; this test
        // pins the fail-loud behavior.
        let tmp = tempfile::tempdir().unwrap();
        let loop_a = tmp.path().join("loop_a");
        let loop_b = tmp.path().join("loop_b");
        std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
        std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();

        let mut s = spec();
        s.tmpdir = loop_a;

        match render_profile(&s, false) {
            Err(SandboxError::ProfileRenderFailed { reason }) => {
                assert!(
                    reason.contains("canonicalize tmpdir"),
                    "error must identify the failing field: {reason}"
                );
            }
            other => panic!("expected ProfileRenderFailed on canonicalize loop, got {other:?}"),
        }
    }

    #[test]
    fn logonly_profile_propagates_render_errors_from_enforce() {
        // If the Enforce profile can't render (e.g. relative extra
        // write dir), LogOnly must fail with the same error variant —
        // we don't want LogOnly masking a configuration bug that
        // Enforce would have surfaced.
        let mut s = spec();
        s.extra_write_dirs = vec![PathBuf::from("relative/path")];
        match render_logonly_profile(&s, false) {
            Err(SandboxError::ProfileRenderFailed { reason }) => {
                assert!(reason.contains("extra_write_dirs[0]"));
            }
            other => panic!("expected ProfileRenderFailed, got {other:?}"),
        }
    }

    // ── Secret-file deny block ──────────────────────────────────────

    /// The deny block appears AFTER the broad
    /// `(allow file-read* (subpath project_dir))` rule. SBPL is
    /// last-match-wins; reversing the order would make the deny a
    /// no-op.
    #[test]
    fn secret_deny_block_comes_after_broad_file_read_allow() {
        let p = render_profile(&spec(), false).unwrap();
        let allow_idx = p
            .find("(allow file-read*")
            .expect("must contain file-read* allow");
        let deny_idx = p
            .find("(deny file-read*")
            .expect("must contain file-read* deny");
        assert!(
            deny_idx > allow_idx,
            "deny block must follow the broad allow for last-match-wins to fire:\n{p}"
        );
    }

    /// A folder a script reads as source, such as a workspace member a
    /// published package depends on, is readable in every mode, and its
    /// secret files are refused as the project's are, even when the
    /// project itself is fully readable.
    #[test]
    fn a_source_folder_is_readable_with_its_secret_files_refused() {
        for (isolation, read_project_full) in [(false, false), (true, false), (false, true)] {
            let mut s = spec();
            s.read_project_full = read_project_full;
            s.source_read_dirs = vec![PathBuf::from("/home/u/ws/packages/shared")];
            let p = render_profile_with_isolation(&s, false, isolation).unwrap();
            let reads = &p[p.find("(allow file-read*\n").unwrap()..];
            let reads = &reads[..reads.find("\n)\n").unwrap()];
            assert!(
                reads.contains(r#"(subpath "/home/u/ws/packages/shared")"#),
                "isolation {isolation}, full {read_project_full}: {p}"
            );
            let denies = &p[p.find("(deny file-read*\n").unwrap()..];
            for denied in [
                r#"(literal "/home/u/ws/packages/shared/.env")"#,
                r#"(literal "/home/u/ws/packages/shared/.npmrc")"#,
            ] {
                assert!(
                    denies.contains(denied),
                    "isolation {isolation}, full {read_project_full}: {denied} missing: {p}"
                );
            }
        }
    }

    /// `.env` is the canonical dotenv file; lifecycle scripts have no
    /// legitimate read need for it.
    #[test]
    fn profile_denies_dotenv_at_project_root() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(
            p.contains(r#"(literal "/home/u/proj/.env")"#),
            "profile must deny project-rooted .env: {p}"
        );
    }

    /// `.env.local`, `.env.production`, etc. are explicitly
    /// enumerated rather than regex-matched for grep-ability and
    /// to avoid over-matching siblings.
    #[test]
    fn profile_denies_env_variant_literals() {
        let p = render_profile(&spec(), false).unwrap();
        for variant in [
            ".env.local",
            ".env.development",
            ".env.development.local",
            ".env.production",
            ".env.production.local",
            ".env.staging",
            ".env.test",
            ".env.test.local",
            ".envrc",
        ] {
            let lit = format!(r#"(literal "/home/u/proj/{variant}")"#);
            assert!(
                p.contains(&lit),
                "profile must deny project-rooted {variant}: {p}"
            );
        }
    }

    /// `.npmrc` is the npm auth-token file; routinely commits or
    /// drops at the project root and is the leak vector M40 closed
    /// at the auth-matching layer.
    #[test]
    fn profile_denies_npmrc() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(p.contains(r#"(literal "/home/u/proj/.npmrc")"#));
    }

    /// `.git/config` carries credential URLs (`https://user:pass@host`).
    #[test]
    fn profile_denies_git_config_and_credentials() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(p.contains(r#"(literal "/home/u/proj/.git/config")"#));
        assert!(p.contains(r#"(literal "/home/u/proj/.git/credentials")"#));
    }

    /// `.netrc` / `_netrc` (Windows form) hold http auth for curl,
    /// git over https, etc.
    #[test]
    fn profile_denies_netrc_forms() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(p.contains(r#"(literal "/home/u/proj/.netrc")"#));
        assert!(p.contains(r#"(literal "/home/u/proj/_netrc")"#));
    }

    /// Conventionally-committed SSH key files. Project-root only —
    /// the canonical location `~/.ssh/id_rsa` is already covered by
    /// the no-blanket-home rule (`.ssh` isn't in any allow subpath).
    #[test]
    fn profile_denies_ssh_keys_at_project_root() {
        let p = render_profile(&spec(), false).unwrap();
        for k in [
            "id_rsa",
            "id_rsa.pub",
            "id_ecdsa",
            "id_ed25519",
            "id_ed25519.pub",
            "id_dsa",
        ] {
            let lit = format!(r#"(literal "/home/u/proj/{k}")"#);
            assert!(p.contains(&lit), "profile must deny {k}: {p}");
        }
    }

    /// `.ssh`, `.aws`, `.kube` etc. are denied as whole subpaths —
    /// `.aws/credentials`, `.kube/config`, every nested file is
    /// unreadable.
    #[test]
    fn profile_denies_credential_subpath_dirs() {
        let p = render_profile(&spec(), false).unwrap();
        for d in [
            ".ssh",
            ".aws",
            ".kube",
            ".gcp",
            ".terraform",
            "secrets",
            "secret",
        ] {
            let sub = format!(r#"(subpath "/home/u/proj/{d}")"#);
            assert!(p.contains(&sub), "profile must deny {d} subpath: {p}");
        }
    }

    /// `*.pem`, `*.key`, `*.pfx`, `*.p12` regex denies at any depth.
    /// The anchored regex must contain both `^/home/u/proj/` (the
    /// escaped project prefix) and the suffix.
    #[test]
    fn profile_denies_pem_and_key_files_via_regex() {
        let p = render_profile(&spec(), false).unwrap();
        for suffix in [r"\\.pem", r"\\.key", r"\\.pfx", r"\\.p12"] {
            let needle = format!(r#"(regex (string-append "^/home/u/proj/.*{suffix}$"))"#);
            assert!(
                p.contains(&needle),
                "profile must contain regex {needle}: {p}"
            );
        }
    }

    /// `*.tfstate` and `*.tfvars` regex denies — terraform state
    /// routinely contains plaintext secrets.
    #[test]
    fn profile_denies_terraform_state_and_vars_via_regex() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(p.contains(r#"(regex (string-append "^/home/u/proj/.*\\.tfstate$"))"#));
        assert!(p.contains(r#"(regex (string-append "^/home/u/proj/.*\\.tfvars$"))"#));
        assert!(p.contains(r#"(regex (string-append "^/home/u/proj/.*\\.tfvars\\.json$"))"#));
    }

    /// Source files are NOT denied — the deny list targets secret
    /// conventions only. A `src/index.ts` or `lib/foo.js` stays
    /// readable.
    #[test]
    fn secret_patterns_do_not_match_source_filenames() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(
            !p.contains(r#"(literal "/home/u/proj/src/index.ts")"#),
            "source files must not appear in the deny block: {p}"
        );
        // `src/`, `lib/`, `app/`, etc. are never in any deny rule.
        for dir in ["src", "lib", "app", "pages", "components", "tests"] {
            let sub = format!(r#"(subpath "/home/u/proj/{dir}")"#);
            assert!(
                !p.contains(&sub) || !is_under_deny_block(&p, &sub),
                "{dir} subpath must not appear inside the deny block: {p}"
            );
        }
    }

    /// Helper: is the given needle inside the `(deny file-read* ... )`
    /// block? Splits on the deny opener and the next `)` at column 0.
    fn is_under_deny_block(profile: &str, needle: &str) -> bool {
        let Some(start) = profile.find("(deny file-read*") else {
            return false;
        };
        let tail = &profile[start..];
        // The deny block ends at the first `)\n` line (the rules
        // inside are 2-space-indented; the closing `)` is column 0).
        let end = tail.find("\n)\n").unwrap_or(tail.len());
        tail[..end].contains(needle)
    }

    /// LogOnly profile inherits the secret-deny block from the
    /// Enforce body. Last-match-wins still applies — the deny
    /// overrides the permissive-with-report fallback for the named
    /// secret paths.
    #[test]
    fn scripts_cannot_read_a_keychain_file_kept_in_the_project() {
        let p = render_profile(&spec(), false).unwrap();
        assert!(
            p.contains(r#"(regex (string-append "^/home/u/proj/.*\\.keychain$"))"#),
            "{p}"
        );
        assert!(
            p.contains(r#"(regex (string-append "^/home/u/proj/.*\\.keychain-db$"))"#),
            "{p}"
        );
    }

    #[test]
    fn keychain_files_are_unreadable_everywhere_but_the_systems_own() {
        let p = render_profile(&spec(), false).unwrap();
        let suffix = r"\.[kK][eE][yY][cC][hH][aA][iI][nN](-[dD][bB])?$";
        let deny = p
            .find(&format!("(deny file-read* (regex #\"{suffix}\"))"))
            .expect("keychain read deny");
        let system = p
            .find(&format!(
                "(allow file-read* (regex #\"^/System/Library/Keychains/[^/]+{suffix}\"))"
            ))
            .expect("system keychains re-allowed");
        let write = p
            .find(&format!("(deny file-write* (regex #\"{suffix}\"))"))
            .expect("keychain write deny");
        assert!(
            deny < system,
            "the system's keychains must be allowed after the deny: {p}"
        );
        assert!(
            p.find("(subpath \"/System\")")
                .is_some_and(|grant| grant < deny),
            "the read deny must follow the read grants it narrows: {p}"
        );
        assert!(
            p.find("(allow file-write*\n")
                .is_some_and(|grant| grant < write),
            "the write deny must follow the write grants it narrows: {p}"
        );
    }

    #[test]
    fn logonly_profile_inherits_secret_deny_block() {
        let p = render_logonly_profile(&spec(), false).unwrap();
        assert!(p.contains("(deny file-read*"));
        assert!(p.contains(r#"(literal "/home/u/proj/.env")"#));
        assert!(p.contains(r#"(subpath "/home/u/proj/.aws")"#));
        assert!(p.contains(r#"(regex (string-append "^/home/u/proj/.*\\.pem$"))"#));
    }

    /// Strict mode (deny_outbound_network=true) does NOT change the
    /// secret-deny block — the denies fire regardless of strict.
    #[test]
    fn secret_deny_block_unchanged_under_strict_mode() {
        let default = render_profile(&spec(), false).unwrap();
        let strict = render_profile(&spec(), true).unwrap();
        // The (deny file-read* ... ) block has identical body in
        // both. Diff is only the network rule.
        let extract_deny = |s: &str| {
            let start = s.find("(deny file-read*").unwrap();
            let tail = &s[start..];
            let end = tail.find("\n)\n").unwrap();
            tail[..end + 3].to_string()
        };
        assert_eq!(extract_deny(&default), extract_deny(&strict));
    }

    /// wiring contract: when `secret_read_allow` is non-empty,
    /// an additional `(allow file-read* ...)` block is emitted AFTER
    /// the deny block. Last-match-wins means the named files become
    /// readable again while the rest of the deny list still applies.
    #[test]
    fn secret_read_allow_emits_allow_override_after_deny() {
        let mut s = spec();
        s.secret_read_allow = vec![PathBuf::from("/home/u/proj/.env")];
        let p = render_profile(&s, false).unwrap();
        let deny_idx = p.find("(deny file-read*").unwrap();
        // The override block opens with `(allow file-read*` AFTER the
        // first such block (the broad project_dir allow). Find the
        // SECOND `(allow file-read*` and assert it's after deny.
        let first_allow = p.find("(allow file-read*").unwrap();
        let second_allow_offset = p[first_allow + 1..]
            .find("(allow file-read*")
            .expect("must have override allow when secret_read_allow non-empty");
        let second_allow = first_allow + 1 + second_allow_offset;
        assert!(
            second_allow > deny_idx,
            "override allow must come after the deny:\n{p}"
        );
        // The override block names the exempted literal.
        let override_block = &p[second_allow..];
        assert!(
            override_block.contains(r#"(literal "/home/u/proj/.env")"#),
            "override block must name the allowed file:\n{p}"
        );
    }

    /// Empty `secret_read_allow` — no override block emitted (
    /// default state).
    #[test]
    fn empty_secret_read_allow_emits_no_override_block() {
        let p = render_profile(&spec(), false).unwrap();
        // Exactly ONE `(allow file-read*` block (the broad project_dir
        // allow) and ZERO follow-up override blocks; the system keychain
        // allow is a single rule.
        let count = p.matches("(allow file-read*\n").count();
        assert_eq!(count, 1, "no override block expected:\n{p}");
    }

    /// Regex escape: project_dirs under
    /// `/private/var/folders/<uuid>/T/...` (the macOS tempdir form
    /// LogOnly tests stage) contain `.` characters that must be
    /// escaped to `\.` in the regex source, or the dot becomes a
    /// wildcard.
    #[test]
    fn regex_escape_literal_path_escapes_dots_and_parens() {
        assert_eq!(
            regex_escape_literal_path("/private/var/folders/xx.tmp/T"),
            r"/private/var/folders/xx\.tmp/T"
        );
        assert_eq!(
            regex_escape_literal_path("/path/with (paren)/dir"),
            r"/path/with \(paren\)/dir"
        );
        assert_eq!(
            regex_escape_literal_path("/safe/normal/path"),
            "/safe/normal/path"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_compiles_quoted_project_paths_and_preserves_secret_denials() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let project = root.join(r#"say-"hi"-app"#);
        let pkg = project.join("node_modules/demo");
        let tmp = root.join("tmp");
        let store = root.join("store");
        let home = root.join("home");
        for dir in [&pkg, &tmp, &store, &home] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(project.join(".env"), "TOP_SECRET=1").unwrap();
        std::fs::write(project.join("cert.pem"), "PRIVATE KEY").unwrap();
        std::fs::write(pkg.join("ok.txt"), "readable").unwrap();

        let s = SandboxSpec {
            package_dir: pkg.clone(),
            project_dir: project.clone(),
            package_name: "demo".into(),
            package_version: "1.0.0".into(),
            store_root: store,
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
        };
        let profile = render_profile(&s, false).unwrap();

        let ok_out = std::process::Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "/bin/cat"])
            .arg(pkg.join("ok.txt"))
            .output()
            .unwrap();
        assert!(
            ok_out.status.success(),
            "quoted path profile should compile and allow package reads: {}",
            String::from_utf8_lossy(&ok_out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&ok_out.stdout), "readable");

        for secret in [project.join(".env"), project.join("cert.pem")] {
            let denied = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "/bin/cat"])
                .arg(&secret)
                .output()
                .unwrap();
            assert!(
                !denied.status.success(),
                "secret {} must stay denied under quoted project path",
                secret.display()
            );
            assert!(
                !String::from_utf8_lossy(&denied.stdout).contains("SECRET")
                    && !String::from_utf8_lossy(&denied.stdout).contains("PRIVATE"),
                "secret contents must not leak"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_compiles_long_escaped_unicode_project_paths() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let mut project = root.clone();
        // Build a valid path under PATH_MAX (1024) whose regex-escaped +
        // SBPL-escaped form exceeds Apple's 1023-byte string literal limit,
        // including multi-byte UTF-8 characters.
        let segment = "a.b.c.d.e.f.g.h.é.i.j.k.l.m.n.o.p.q.r.s.t.u.v.w.x.y.z";
        while project.as_os_str().len() + segment.len() + 1 < 860 {
            project.push(segment);
        }
        let pkg = project.join("pkg");
        let tmp = root.join("tmp");
        let store = root.join("store");
        let home = root.join("home");
        for dir in [&pkg, &tmp, &store, &home] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(project.join("cert.pem"), "LONG_SECRET").unwrap();

        let s = SandboxSpec {
            package_dir: pkg,
            project_dir: project.clone(),
            package_name: "demo".into(),
            package_version: "1.0.0".into(),
            store_root: store,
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
        };
        let profile = render_profile(&s, false).unwrap();

        let ok_out = std::process::Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "/usr/bin/true"])
            .output()
            .unwrap();
        assert!(
            ok_out.status.success(),
            "long escaped unicode path profile should compile cleanly: {}",
            String::from_utf8_lossy(&ok_out.stderr)
        );

        let denied = std::process::Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "/bin/cat"])
            .arg(project.join("cert.pem"))
            .output()
            .unwrap();
        assert!(
            !denied.status.success(),
            "pem secret must remain denied under long escaped unicode path"
        );
    }

    #[test]
    fn translated_node_starts_under_default_and_strict_seatbelt_profiles() {
        for deny_network in [false, true] {
            let profile = render_profile(&spec(), deny_network).unwrap();
            assert!(
                profile.contains("(subpath \"/Library/Apple/usr/libexec/oah\")"),
                "Rosetta runtime directory must be readable when deny_network={deny_network}"
            );
            #[cfg(target_os = "macos")]
            {
                let out = std::process::Command::new("/usr/bin/sandbox-exec")
                    .args(["-p", &profile, "/usr/bin/true"])
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "profile must compile when deny_network={deny_network}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );

                // On Apple Silicon hosts with Rosetta installed, verify an actual
                // x86_64 translated process launches cleanly inside the profile.
                #[cfg(target_arch = "aarch64")]
                if Path::new("/Library/Apple/usr/libexec/oah/libRosettaRuntime").exists() {
                    let translated = std::process::Command::new("/usr/bin/sandbox-exec")
                        .args(["-p", &profile, "/usr/bin/arch", "-x86_64", "/usr/bin/true"])
                        .output()
                        .unwrap();
                    assert!(
                        translated.status.success(),
                        "Rosetta x86_64 process must start when deny_network={deny_network}: {}",
                        String::from_utf8_lossy(&translated.stderr)
                    );
                }
            }
        }
    }

    #[test]
    fn scheme_quote_strict_splits_literals_above_sbpl_limit_on_utf8_boundaries() {
        let long_utf8 = format!("/{}", "aé_".repeat(360));
        assert!(long_utf8.len() > 1023);
        let quoted = scheme_quote_strict(&long_utf8, "test_long_utf8").unwrap();
        assert!(
            quoted.starts_with("(string-append "),
            "strings exceeding 1000 bytes must split with string-append: {}",
            &quoted[..quoted.len().min(60)]
        );
        assert!(quoted.ends_with(')'));
        #[cfg(target_os = "macos")]
        {
            let mut profile = render_profile(&spec(), false).unwrap();
            profile.push_str(&format!("\n(deny file-read* (literal {quoted}))\n"));
            let out = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "/usr/bin/true"])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "split UTF-8 SBPL literal must compile under sandbox-exec (status={}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_seatbelt_local_bin_runtime_grant_denies_local_share_secrets() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let home = root.join("home");
        let local_bin = home.join(".local/bin");
        let local_share = home.join(".local/share");
        let pkg = root.join("pkg");
        let project = root.join("project");
        let store = root.join("store");
        let tmp = root.join("tmp");
        for dir in [&local_bin, &local_share, &pkg, &project, &store, &tmp] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let runtime_file = local_bin.join("node");
        let secret_file = local_share.join("secret.txt");
        std::fs::write(&runtime_file, "RUNTIME_MARKER").unwrap();
        std::fs::write(&secret_file, "LOCAL_SHARE_SECRET").unwrap();

        let s = SandboxSpec {
            package_dir: pkg,
            project_dir: project,
            package_name: "demo".into(),
            package_version: "1.0.0".into(),
            store_root: store,
            home_dir: home,
            tmpdir: tmp,
            read_project_full: false,
            secret_read_allow: Vec::new(),
            dependency_read_dirs: vec![local_bin],
            dependency_links: Vec::new(),
            dependency_package_roots: Vec::new(),
            workspace_read_dirs: Vec::new(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: Vec::new(),
            extra_write_dirs: Vec::new(),
        };
        let profile = render_profile(&s, false).unwrap();

        let allowed = std::process::Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "/bin/cat"])
            .arg(&runtime_file)
            .output()
            .unwrap();
        assert!(
            allowed.status.success(),
            "granted ~/.local/bin runtime must be readable: {}",
            String::from_utf8_lossy(&allowed.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&allowed.stdout), "RUNTIME_MARKER");

        let denied = std::process::Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "/bin/cat"])
            .arg(&secret_file)
            .output()
            .unwrap();
        assert!(
            !denied.status.success(),
            "~/.local/share/secret.txt must stay denied when only ~/.local/bin is granted"
        );
        assert!(!String::from_utf8_lossy(&denied.stdout).contains("LOCAL_SHARE_SECRET"));
    }

    #[test]
    fn seatbelt_grants_volta_runtime_config_without_exposing_home_secrets() {
        let profile = render_profile(&spec(), false).unwrap();
        for rel in [
            "/home/u/.volta/bin",
            "/home/u/.volta/tools/user",
            "/home/u/.volta/tools/image",
            "/home/u/.volta/tools/inventory",
        ] {
            let needle = format!("(subpath \"{rel}\")");
            assert!(
                profile.contains(&needle),
                "expected Volta runtime read rule {needle}"
            );
        }
        assert!(
            !profile.contains("(subpath \"/home/u\")"),
            "must never grant whole home directory"
        );
    }

    /// Sanity: the deny block is well-formed Scheme — opens with
    /// `(deny file-read*`, closes with `)`, no orphaned tokens.
    #[test]
    fn secret_deny_block_is_well_formed() {
        let p = render_profile(&spec(), false).unwrap();
        let start = p.find("(deny file-read*").unwrap();
        let tail = &p[start..];
        let end = tail.find("\n)\n").unwrap();
        let block = &tail[..end + 3];
        // Balanced parens within the block.
        let opens = block.matches('(').count();
        let closes = block.matches(')').count();
        assert_eq!(opens, closes, "unbalanced parens in deny block:\n{block}");
    }

    #[test]
    fn seatbelt_secret_deny_blocks_stay_constant_for_four_hundred_workspace_siblings() {
        let ws = tempfile::tempdir().unwrap();
        let packages = ws.path().join("packages");
        std::fs::create_dir_all(&packages).unwrap();
        let mut sibling_dirs = Vec::with_capacity(400);
        for idx in 0..400 {
            let dir = packages.join(format!("pkg-{idx:03}"));
            std::fs::create_dir_all(&dir).unwrap();
            sibling_dirs.push(dir);
        }

        let mut two_spec = spec();
        two_spec.project_dir = sibling_dirs[0].clone();
        two_spec.source_read_dirs = sibling_dirs[1..3].to_vec();
        let profile_two = render_profile(&two_spec, false).unwrap();

        let mut many_spec = spec();
        many_spec.project_dir = sibling_dirs[0].clone();
        many_spec.source_read_dirs = sibling_dirs[1..].to_vec();
        let profile_many = render_profile(&many_spec, false).unwrap();

        let deny_blocks_two = profile_two.matches("(deny file-read*").count();
        let deny_blocks_many = profile_many.matches("(deny file-read*").count();
        assert_eq!(
            deny_blocks_two, deny_blocks_many,
            "secret deny block count must stay O(1) across 400 sibling source dirs"
        );
        assert!(
            profile_many.len() < 64 * 1024,
            "400-member seatbelt profile must stay well below ARG_MAX, got {} bytes",
            profile_many.len()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_sibling_denies_preserve_project_src_secrets_and_workspace_node_modules_pem() {
        let ws = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(ws.path()).unwrap();
        let pkg_a = root.join("packages/pkg-a");
        let pkg_b = root.join("packages/pkg-b");
        let pkg_build = root.join("packages/build");
        let deep_w1 = root.join("services/api/workers/w1");
        let ws_nm = root.join("node_modules/ca-pkg");
        let tmp_dir = root.join("tmp");
        let store_dir = root.join("store");
        let home_dir = root.join("home");
        for d in [
            pkg_a.join("src/secrets"),
            pkg_b.clone(),
            pkg_build.clone(),
            deep_w1.clone(),
            ws_nm.clone(),
            tmp_dir.clone(),
            store_dir.clone(),
            home_dir.clone(),
        ] {
            std::fs::create_dir_all(&d).unwrap();
        }
        std::fs::write(pkg_a.join("src/secrets/index.ts"), "export const ok = 1;").unwrap();
        std::fs::write(pkg_build.join(".env"), "BUILD_SECRET=1").unwrap();
        std::fs::write(deep_w1.join(".env"), "WORKER_SECRET=1").unwrap();
        std::fs::write(ws_nm.join("ca.pem"), "CERT").unwrap();

        let mut s = spec();
        s.package_dir = pkg_a.clone();
        s.project_dir = pkg_a.clone();
        s.tmpdir = tmp_dir;
        s.store_root = store_dir;
        s.home_dir = home_dir;
        s.dependency_read_dirs = vec![root.join("node_modules")];
        s.source_read_dirs = vec![pkg_b, pkg_build.clone(), deep_w1.clone()];

        let sandbox = crate::macos::SeatbeltSandbox::new(
            s,
            crate::SandboxMode::Enforce,
            crate::SandboxOptions::default(),
        )
        .unwrap();

        let probe_script = format!(
            "cat '{}' >/dev/null && echo READ_SRC_SECRETS; \
             cat '{}' >/dev/null && echo READ_NM_PEM; \
             cat '{}' >/dev/null 2>&1 && echo LEAK_BUILD_ENV || echo DENIED_BUILD_ENV; \
             cat '{}' >/dev/null 2>&1 && echo LEAK_DEEP_ENV || echo DENIED_DEEP_ENV",
            pkg_a.join("src/secrets/index.ts").display(),
            ws_nm.join("ca.pem").display(),
            pkg_build.join(".env").display(),
            deep_w1.join(".env").display(),
        );
        let mut cmd = crate::SandboxedCommand::new("/bin/sh")
            .arg("-c")
            .arg(probe_script);
        cmd.stdout = crate::SandboxStdio::Piped;
        cmd.stderr = crate::SandboxStdio::Piped;
        let out = crate::Sandbox::spawn(&sandbox, cmd)
            .unwrap()
            .wait_with_output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("READ_SRC_SECRETS"), "stdout={stdout}");
        assert!(stdout.contains("READ_NM_PEM"), "stdout={stdout}");
        assert!(stdout.contains("DENIED_BUILD_ENV"), "stdout={stdout}");
        assert!(stdout.contains("DENIED_DEEP_ENV"), "stdout={stdout}");
    }

    #[test]
    fn seatbelt_nested_workspace_member_keeps_secret_denies_when_parent_member_is_also_source() {
        let ws = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(ws.path()).unwrap();
        let pkg_a = root.join("packages/a");
        let pkg_b = root.join("packages/b");
        let pkg_c = root.join("packages/c");
        let nested_p = root.join("packages/b/plugins/p");
        for d in [&pkg_a, &pkg_b, &pkg_c, &nested_p] {
            std::fs::create_dir_all(d).unwrap();
        }

        let mut s = spec();
        s.package_dir = pkg_a.clone();
        s.project_dir = pkg_a;
        s.source_read_dirs = vec![pkg_b, pkg_c, nested_p.clone()];

        let profile = render_profile(&s, false).unwrap();
        let nested_env = format!("(literal \"{}/.env\")", nested_p.display());
        let nested_secrets = format!("(subpath \"{}/secrets\")", nested_p.display());
        assert!(
            profile.contains(&nested_env),
            "nested workspace member must keep .env deny: {profile}"
        );
        assert!(
            profile.contains(&nested_secrets),
            "nested workspace member must keep secrets/ deny: {profile}"
        );
    }

    #[test]
    fn seatbelt_flat_workspace_root_project_full_read_keeps_sibling_member_env_denied() {
        let ws = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(ws.path()).unwrap();
        let lib1 = root.join("lib1");
        let lib2 = root.join("lib2");
        for d in [&lib1, &lib2] {
            std::fs::create_dir_all(d).unwrap();
        }

        let mut s = spec();
        s.package_dir = root.clone();
        s.project_dir = root.clone();
        s.read_project_full = true;
        s.source_read_dirs = vec![lib1, lib2];

        let profile = render_profile(&s, false).unwrap();
        let deny_pos = profile
            .find("(deny file-read*")
            .expect("sibling secret denies must be emitted");
        let write_pos = profile
            .find("(allow file-write*")
            .expect("file-write section must follow file-read denies");
        let read_after_deny = &profile[deny_pos..write_pos];
        let reallow_root = format!("(subpath \"{}\")", root.display());
        assert!(
            !read_after_deny.contains(&reallow_root),
            "flat workspace root with read_project_full must not re-allow workspace root in file-read* after sibling secret denies: {read_after_deny}"
        );
    }

    #[test]
    fn seatbelt_read_project_full_reallow_preserves_nested_sibling_and_single_member_denies_and_respects_isolation()
     {
        let ws = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(ws.path()).unwrap();
        let pkg_a = root.join("packages/a");
        let pkg_b = root.join("packages/b");
        let pkg_c = root.join("packages/c");
        let nested_p1 = pkg_a.join("plugins/p1");
        let nested_p2 = pkg_a.join("plugins/p2");
        let nested_single = pkg_a.join("extra/solo");
        for d in [
            &pkg_a,
            &pkg_b,
            &pkg_c,
            &nested_p1,
            &nested_p2,
            &nested_single,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }

        let mut s = spec();
        s.package_dir = pkg_a.clone();
        s.project_dir = pkg_a.clone();
        s.read_project_full = true;
        s.source_read_dirs = vec![pkg_b, pkg_c, nested_p1, nested_p2, nested_single.clone()];

        let profile = render_profile(&s, false).unwrap();
        let write_pos = profile
            .find("(allow file-write*")
            .expect("file-write section");
        let read_section = &profile[..write_pos];
        let reallow_a = format!("(allow file-read*\n  (subpath \"{}\")\n)", pkg_a.display());
        let reallow_pos = read_section.find(&reallow_a).expect(
            "read_project_full must re-allow project_dir after outer sibling parent denies",
        );
        let after_reallow = &read_section[reallow_pos + reallow_a.len()..];
        assert!(
            after_reallow.contains("/packages/a/plugins/"),
            "nested sibling parent denies under project_dir must appear after read_project_full re-allow: {after_reallow}"
        );
        let nested_single_env = format!("(literal \"{}/.env\")", nested_single.display());
        assert!(
            after_reallow.contains(&nested_single_env),
            "single nested member deny under project_dir must appear after read_project_full re-allow: {after_reallow}"
        );

        let isolated = render_profile_with_toolchain(&s, false, true, None).unwrap();
        let iso_write_pos = isolated
            .find("(allow file-write*")
            .expect("file-write section");
        assert!(
            !isolated[..iso_write_pos].contains(&reallow_a),
            "build_cache_isolation must suppress read_project_full re-allow block"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_flat_workspace_with_build_cache_isolation_reads_node_modules_and_denies_sibling_env()
     {
        let ws = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(ws.path()).unwrap();
        let app = root.join("app");
        let lib1 = root.join("lib1");
        let lib2 = root.join("lib2");
        let nm_ca = root.join("node_modules/ca-pkg");
        let nm_secrets = root.join("node_modules/secrets");
        let nm_virtual_ca = root.join("node_modules/.lpm/ca-pkg@1/node_modules/ca-pkg");
        let tmp_dir = root.join("tmp");
        let store_dir = root.join("store");
        let home_dir = root.join("home");
        for d in [
            &app,
            &lib1,
            &lib2,
            &nm_ca,
            &nm_secrets,
            &nm_virtual_ca,
            &tmp_dir,
            &store_dir,
            &home_dir,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(nm_ca.join("ca.pem"), "CERT").unwrap();
        std::fs::write(nm_secrets.join("index.js"), "module.exports = 1;").unwrap();
        std::fs::write(nm_virtual_ca.join("ca.pem"), "VIRTUAL_CERT").unwrap();
        std::fs::write(lib1.join(".env"), "SIBLING_SECRET=1").unwrap();

        let mut s = spec();
        s.package_dir = app.clone();
        s.project_dir = app;
        s.tmpdir = tmp_dir;
        s.store_root = store_dir;
        s.home_dir = home_dir;
        s.dependency_read_dirs = vec![
            root.join("node_modules"),
            root.join("node_modules/.lpm/ca-pkg@1/node_modules"),
        ];
        s.source_read_dirs = vec![lib1.clone(), lib2];

        let options = crate::SandboxOptions {
            build_cache_isolation: true,
            ..crate::SandboxOptions::default()
        };
        let sandbox =
            crate::macos::SeatbeltSandbox::new(s, crate::SandboxMode::Enforce, options).unwrap();

        let probe_script = format!(
            "cat '{}' >/dev/null && echo READ_NM_PEM; \
             cat '{}' >/dev/null && echo READ_NM_SECRETS; \
             cat '{}' >/dev/null && echo READ_VIRTUAL_PEM; \
             cat '{}' >/dev/null 2>&1 && echo LEAK_LIB1_ENV || echo DENIED_LIB1_ENV",
            nm_ca.join("ca.pem").display(),
            nm_secrets.join("index.js").display(),
            nm_virtual_ca.join("ca.pem").display(),
            lib1.join(".env").display(),
        );
        let mut cmd = crate::SandboxedCommand::new("/bin/sh")
            .arg("-c")
            .arg(probe_script);
        cmd.stdout = crate::SandboxStdio::Piped;
        cmd.stderr = crate::SandboxStdio::Piped;
        let out = crate::Sandbox::spawn(&sandbox, cmd)
            .unwrap()
            .wait_with_output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("READ_NM_PEM"), "stdout={stdout}");
        assert!(stdout.contains("READ_NM_SECRETS"), "stdout={stdout}");
        assert!(stdout.contains("READ_VIRTUAL_PEM"), "stdout={stdout}");
        assert!(stdout.contains("DENIED_LIB1_ENV"), "stdout={stdout}");
    }
}
