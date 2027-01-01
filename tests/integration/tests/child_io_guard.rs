//! AST source guard preventing direct inherited-stdio child launches outside
//! `lpm_runner::child_io`.
//!
//! Any child process that may receive Vault environment values must route
//! inherited stdout/stderr through `lpm_runner::child_io` (fast path when no
//! masking patterns are active, PTY/pipe interposer when active). Direct
//! `Stdio::inherit()` / `Stdio::from(...)` on output streams,
//! `SandboxStdio::Inherit` on output streams, or unaudited `Command::status()` /
//! `Command::spawn()` / `CommandExt::exec()` / `env_access::spawn()` /
//! `prepare_wait()` calls fail this guard unless explicitly audited as
//! non-Vault helpers.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use syn::parse::Parse;
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{
    Attribute, Expr, ExprAssign, ExprCall, ExprField, ExprMethodCall, ExprPath, ExprStruct,
    FieldValue, File, ImplItemFn, ItemFn, ItemMod, ItemType, ItemUse, Member, Meta, Token, Type,
    UseTree,
};

const AUDITED_OUTPUT_INHERIT_EXCEPTIONS: &[(&str, &str)] = &[
    // OS certificate trust-store installer (`security` / `sudo`), no Vault env.
    (
        "crates/lpm-cert/src/trust.rs",
        "run_interactive_trust_command",
    ),
    // Conversion from `SandboxStdio` enum (checked separately by `SandboxStdio::Inherit` rule).
    ("crates/lpm-sandbox/src/lib.rs", "from"),
];

const AUDITED_NON_PIPED_OUTPUT_STDIO_EXCEPTIONS: &[(&str, &str)] = &[
    // OS certificate trust-store installer redirects stdout to stderr, no Vault env.
    (
        "crates/lpm-cert/src/trust.rs",
        "run_interactive_trust_command",
    ),
    // Shared OS service install helper redirects stdout to stderr, no Vault env.
    (
        "crates/lpm-cli-infra/src/user_service.rs",
        "run_checked_inherited",
    ),
    // Background proxy daemon redirects stdout/stderr to dedicated log files, no Vault env.
    (
        "crates/lpm-cli-infra/src/proxy/mod.rs",
        "start_proxy_service",
    ),
    (
        "crates/lpm-cli-infra/src/proxy/mod.rs",
        "ensure_detached_started_with_options",
    ),
    // Swift manifest helper pipes stdout/stderr via `std::io::pipe()`, no Vault env.
    (
        "crates/lpm-cli-core/src/swift_manifest/tool_output.rs",
        "run_forwarding_output_to_with_diagnostics",
    ),
    // Detached menubar session relaunch clears env (no Vault env) and redirects
    // `lpm`'s own outer stdout/stderr to an owner-only `0o600` log file; the
    // spawned `lpm` CLI handles Vault env loading and child output masking.
    (
        "crates/lpm-sessions/src/relaunch.rs",
        "spawn_session_detached",
    ),
];

const AUDITED_SANDBOX_STDIN_INHERIT_EXCEPTIONS: &[(&str, &str)] = &[
    // Lifecycle script sandbox uses `SandboxStdio::Piped` for stdout/stderr and
    // inherits stdin only when running interactively.
    (
        "crates/lpm-cli-install/src/rebuild/script_execution.rs",
        "execute_phase",
    ),
];

const AUDITED_RUNNER_SPAWN_EXCEPTIONS: &[(&str, &str)] = &[
    // Central env-access spawn chokepoint used by `child_io` and piped launchers.
    ("crates/lpm-runner/src/env_access.rs", "spawn"),
    // Dev orchestrator service launcher (stdout/stderr piped through `ActiveStreamMasker`).
    (
        "crates/lpm-runner/src/orchestrator.rs",
        "spawn_service_command_with_hooks",
    ),
    // OS port-owner probe (`stdout(piped)`, `stderr(null)`), no Vault env.
    (
        "crates/lpm-runner/src/ports.rs",
        "command_stdout_capped_until",
    ),
];

const AUDITED_ENV_ACCESS_SPAWN_EXCEPTIONS: &[(&str, &str)] = &[
    // Piped/captured execution wrapper in `execution.rs` (stdout/stderr piped and masked).
    ("crates/lpm-runner/src/execution.rs", "capture_in_session"),
    // Piped dev-server launcher (`stdout(piped)`, `stderr(piped)`, masked via `ActiveStreamMasker`).
    (
        "crates/lpm-runner/src/shell.rs",
        "spawn_shell_with_endpoint_using",
    ),
    // Piped tee launcher (`stdout(piped)`, `stderr(piped)`, masked via `ActiveStreamMasker`).
    (
        "crates/lpm-runner/src/shell.rs",
        "spawn_shell_tee_with_reserved_stdout",
    ),
    // Piped capture launcher (`stdout(piped)`, `stderr(piped)`, masked via `ActiveStreamMasker`).
    ("crates/lpm-runner/src/shell.rs", "spawn_command_capture"),
    // Piped prefixed launcher (`stdout(piped)`, `stderr(piped)`, masked via `ActiveStreamMasker`).
    ("crates/lpm-runner/src/shell.rs", "spawn_shell_prefixed"),
];

const AUDITED_PREPARE_WAIT_EXCEPTIONS: &[(&str, &str)] = &[
    // Forwarding wrapper to `prepare_wait_detached(false)` inside `execution.rs`.
    ("crates/lpm-runner/src/execution.rs", "prepare_wait"),
    // Piped tee launcher (`stdout(piped)`, `stderr(piped)`, masked via `ActiveStreamMasker`).
    (
        "crates/lpm-runner/src/shell.rs",
        "spawn_shell_tee_with_reserved_stdout",
    ),
    // Piped capture launcher (`stdout(piped)`, `stderr(piped)`, masked via `ActiveStreamMasker`).
    ("crates/lpm-runner/src/shell.rs", "spawn_command_capture"),
    // Piped prefixed launcher (`stdout(piped)`, `stderr(piped)`, masked via `ActiveStreamMasker`).
    ("crates/lpm-runner/src/shell.rs", "spawn_shell_prefixed"),
];

const REQUIRED_HARDENED_LAUNCHERS: &[(&str, &str)] = &[
    (
        "crates/lpm-runner/src/shell.rs",
        "spawn_shell_with_endpoint_using",
    ),
    (
        "crates/lpm-runner/src/shell.rs",
        "spawn_shell_tee_with_reserved_stdout",
    ),
    ("crates/lpm-runner/src/shell.rs", "spawn_command_capture"),
    ("crates/lpm-runner/src/shell.rs", "spawn_shell_prefixed"),
    (
        "crates/lpm-runner/src/orchestrator.rs",
        "spawn_service_command_with_hooks",
    ),
];

const AUDITED_CLI_COMMAND_EXCEPTIONS: &[(&str, &str)] = &[
    // `sudo` / platform elevation helper before Vault env loading.
    (
        "crates/lpm-cli-approval/src/elevation.rs",
        "run_platform_helper",
    ),
    // Nested package-manager shim runs INSIDE an already-interposed child process.
    (
        "crates/lpm-cli-core/src/commands/run/nested_pm.rs",
        "exit_with_shim",
    ),
    // Replaces process with a Sigstore-verified LPM binary before any Vault env is loaded.
    (
        "crates/lpm-cli-core/src/package_manager_switch.rs",
        "exec_switched_binary",
    ),
    // Opens local file/directory in OS file manager (`open`/`xdg-open`), no Vault env.
    (
        "crates/lpm-cli-core/src/commands/skills/dashboard.rs",
        "reveal_in_file_manager",
    ),
    // Opens validated `lpm-vault://` deep link via macOS `/usr/bin/open` with null stdio, no Vault env.
    ("crates/lpm-cli-env/src/inspect.rs", "open_in_vault"),
    // Background detached update-check / helper spawn with null stdio, no Vault env.
    (
        "crates/lpm-cli-core/src/cli/helpers.rs",
        "spawn_background_update_check",
    ),
    // Fire-and-forget OS `ps` probe for process tree cleanup (stdout piped), no Vault env.
    (
        "crates/lpm-sandbox/src/process_tree.rs",
        "collect_unix_descendants",
    ),
    // Toolchain version probe with piped stdout and timeout, no Vault env.
    (
        "crates/lpm-cli-install/src/rebuild/build_cache.rs",
        "run_bounded_toolchain_probe_with_timeout",
    ),
    // Policy extension subprocess (piped stdio), no Vault env.
    (
        "crates/lpm-cli-install/src/install/policy_extensions.rs",
        "run_policy_extension",
    ),
    // `swift package-registry login`, no project Vault env.
    (
        "crates/lpm-cli-core/src/commands/swift_registry.rs",
        "run_swift_login",
    ),
    // `swift --version` probe (`stdout(null)`, `stderr(null)`), no project Vault env.
    (
        "crates/lpm-cli-core/src/commands/swift_registry.rs",
        "configure_project_scope",
    ),
    // Background proxy daemon launcher (stdio redirected to log files), no Vault env.
    (
        "crates/lpm-cli-infra/src/proxy/mod.rs",
        "start_proxy_service",
    ),
    // Background proxy daemon `Command::spawn` function pointer (log files), no Vault env.
    (
        "crates/lpm-cli-infra/src/proxy/mod.rs",
        "spawn_detached_daemon",
    ),
    // MCP local tool runner `Command::spawn` function pointer (captured & masked via `CaptureSession`).
    ("crates/lpm-cli-mcp/src/local_tools.rs", "new"),
    // Shared OS service helper (`sudo`/`runas`/`launchctl`/`systemctl`/`schtasks`), no Vault env.
    (
        "crates/lpm-cli-infra/src/user_service.rs",
        "run_checked_status",
    ),
    // Privileged `tee` helper writing root config files (`stdout(null)`), no Vault env.
    (
        "crates/lpm-cli-infra/src/proxy/root_fs.rs",
        "stream_as_root",
    ),
    // OS native security approval helper (TouchID/Polkit/Hello), no Vault env.
    (
        "crates/lpm-cli-approval/src/security_approval/native_auth.rs",
        "run_native_auth_command",
    ),
    // Swift manifest parser subprocess (`swift package dump-package`), no Vault env.
    (
        "crates/lpm-cli-core/src/swift_manifest.rs",
        "spawn_cancelable_command",
    ),
    // User crontab writer (`crontab -`, piped stdio), no Vault env.
    (
        "crates/lpm-cli-infra/src/cron/platform.rs",
        "write_user_crontab",
    ),
    // Unattended cron job launcher (null stdin, piped stdout/stderr masked via `ActiveStreamMasker`).
    (
        "crates/lpm-cli-infra/src/cron/runner.rs",
        "run_child_with_timeout_and_logs",
    ),
    // Detached cron runner launcher (`lpm internal-cron-run`, null stdio), no Vault env.
    (
        "crates/lpm-cli-infra/src/cron/tick.rs",
        "spawn_detached_runner",
    ),
    // Detached cron dispatcher self-resync (`lpm cron sync`, null stdio), no Vault env.
    (
        "crates/lpm-cli-infra/src/cron/tick.rs",
        "spawn_detached_dispatcher_resync",
    ),
    // macOS `launchctl print` probe (`stdout(null)`, `stderr(null)`), no Vault env.
    (
        "crates/lpm-cli-infra/src/proxy/proxy_platform.rs",
        "macos_launch_agent_loaded",
    ),
    // Cancellable `git` release-plan subprocess (`stdin(null)`, piped stdout/stderr), no Vault env.
    (
        "crates/lpm-cli-core/src/release_plan/version_git.rs",
        "run_git_command_cancellable",
    ),
    // Hardened `git cat-file --batch` blob streamer (piped stdio), no Vault env.
    (
        "crates/lpm-cli-core/src/commands/workspace_check.rs",
        "stream_git_blobs_batch",
    ),
    // Hardened `git cat-file --batch-check` metadata query (piped stdio), no Vault env.
    (
        "crates/lpm-cli-core/src/commands/workspace_check.rs",
        "run_git_cat_file_batch",
    ),
    // Streaming lint/tool tee delegates to `lpm_runner::child_io` whenever secret masking is
    // active; the direct `.spawn()` branch runs only with piped stdout/stderr when unmasked.
    (
        "crates/lpm-cli-core/src/commands/tool_execution/process.rs",
        "run_streaming_tee_sync",
    ),
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonical workspace root")
}

/// Collect production `.rs` files from every `crates/<pkg>/src/` directory.
///
/// Top-level `tests/`, `benches/`, `examples/`, and `fuzz/` directories live
/// outside `src/` and are excluded by Cargo package layout. Within `src/`,
/// files are ONLY excluded when their declaring parent module gates them with
/// `#[cfg(test)]` (or `#[cfg(all(test, ...))]`), or the file itself starts with
/// `#![cfg(test)]`.
fn collect_crate_src_files(root: &Path) -> Vec<PathBuf> {
    let crates_dir = root.join("crates");
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&crates_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let src_dir = entry.path().join("src");
        if src_dir.is_dir() {
            collect_rs_recursive(&src_dir, &mut out);
        }
    }
    out.sort();
    out
}

fn collect_rs_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_recursive(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Evaluate whether a `syn::Meta` inside `#[cfg(...)]` is ONLY active when
/// `cfg(test)` is enabled.
///
/// - `test` -> true
/// - `all(a, b, ...)` -> true if ANY argument requires `test`
/// - `any(a, b, ...)` -> true ONLY if non-empty and ALL arguments require `test`
/// - `not(...)` -> false (`not(test)` is production!)
/// - `k = v` -> false
fn cfg_meta_requires_test(meta: &Meta) -> bool {
    match meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::List(list) if list.path.is_ident("all") => list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .is_ok_and(|args| args.iter().any(cfg_meta_requires_test)),
        Meta::List(list) if list.path.is_ident("any") => list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .is_ok_and(|args| !args.is_empty() && args.iter().all(cfg_meta_requires_test)),
        Meta::List(_) | Meta::NameValue(_) => false,
    }
}

fn is_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr.path().is_ident("test") {
            return true;
        }
        if !attr.path().is_ident("cfg") {
            return false;
        }
        match &attr.meta {
            Meta::List(list) => list
                .parse_args_with(Meta::parse)
                .is_ok_and(|inner| cfg_meta_requires_test(&inner)),
            _ => false,
        }
    })
}

fn mod_path_attr(attrs: &[Attribute]) -> Option<String> {
    for attr in attrs {
        if attr.path().is_ident("path")
            && let Meta::NameValue(nv) = &attr.meta
            && let Expr::Lit(lit) = &nv.value
            && let syn::Lit::Str(s) = &lit.lit
        {
            return Some(s.value());
        }
    }
    None
}

/// Collect candidate external module file/directory paths referenced by
/// `#[cfg(test)] mod <name>;` items inside `file`.
fn collect_cfg_test_external_mods(
    source_path: &Path,
    file: &File,
    excluded_files: &mut HashSet<PathBuf>,
    excluded_dirs: &mut HashSet<PathBuf>,
) {
    struct ModDeclCollector<'a> {
        parent_dir: &'a Path,
        stem_dir: Option<PathBuf>,
        excluded_files: &'a mut HashSet<PathBuf>,
        excluded_dirs: &'a mut HashSet<PathBuf>,
    }

    impl<'ast> Visit<'ast> for ModDeclCollector<'_> {
        fn visit_item_mod(&mut self, node: &'ast ItemMod) {
            if node.content.is_none() && is_test_only(&node.attrs) {
                if let Some(explicit) = mod_path_attr(&node.attrs) {
                    let target = self.parent_dir.join(&explicit);
                    if target.is_file() {
                        self.excluded_files.insert(target);
                    }
                    if let Some(stem) = Path::new(&explicit).file_stem().and_then(|s| s.to_str()) {
                        let subdir = self.parent_dir.join(stem);
                        if subdir.is_dir() {
                            self.excluded_dirs.insert(subdir);
                        }
                    }
                } else {
                    let name = node.ident.to_string();
                    let mut bases = vec![self.parent_dir.to_path_buf()];
                    if let Some(stem_dir) = &self.stem_dir {
                        bases.push(stem_dir.clone());
                    }
                    for base in bases {
                        let direct = base.join(format!("{name}.rs"));
                        if direct.is_file() {
                            self.excluded_files.insert(direct);
                        }
                        let subdir = base.join(&name);
                        if subdir.is_dir() {
                            self.excluded_dirs.insert(subdir);
                        }
                    }
                }
                return;
            }
            if is_test_only(&node.attrs) {
                return;
            }
            syn::visit::visit_item_mod(self, node);
        }
    }

    let Some(parent_dir) = source_path.parent() else {
        return;
    };
    let file_name = source_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let stem_dir = if matches!(file_name, "lib.rs" | "main.rs" | "mod.rs") {
        None
    } else {
        source_path.file_stem().map(|stem| parent_dir.join(stem))
    };

    let mut collector = ModDeclCollector {
        parent_dir,
        stem_dir,
        excluded_files,
        excluded_dirs,
    };
    collector.visit_file(file);
}

fn path_segments(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|seg| seg.ident.to_string())
        .collect()
}

fn path_ends_with(path: &syn::Path, suffix: &[&str]) -> bool {
    let segs = path_segments(path);
    if segs.len() < suffix.len() {
        return false;
    }
    segs[segs.len() - suffix.len()..]
        .iter()
        .zip(suffix.iter())
        .all(|(a, b)| a == b)
}

#[derive(Default)]
struct ImportAliases {
    stdio_types: HashSet<String>,
    sandbox_stdio_types: HashSet<String>,
    sandbox_inherit_idents: HashSet<String>,
    command_types: HashSet<String>,
    env_access_mod_aliases: HashSet<String>,
    env_access_spawn_idents: HashSet<String>,
}

impl ImportAliases {
    fn new() -> Self {
        let mut this = Self::default();
        this.stdio_types.insert("Stdio".to_string());
        this.sandbox_stdio_types.insert("SandboxStdio".to_string());
        this.command_types.insert("Command".to_string());
        this.env_access_mod_aliases.insert("env_access".to_string());
        this
    }

    fn record_type_alias(&mut self, node: &ItemType) {
        let alias = node.ident.to_string();
        if let Type::Path(tp) = node.ty.as_ref() {
            let segs = path_segments(&tp.path);
            if let Some(last) = segs.last() {
                if self.stdio_types.contains(last) {
                    self.stdio_types.insert(alias.clone());
                }
                if self.sandbox_stdio_types.contains(last) {
                    self.sandbox_stdio_types.insert(alias.clone());
                }
                if self.command_types.contains(last) && !segs.iter().any(|s| s == "clap") {
                    self.command_types.insert(alias);
                }
            }
        }
    }

    fn record_use_tree(&mut self, prefix: &mut Vec<String>, tree: &UseTree) {
        match tree {
            UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.record_use_tree(prefix, &p.tree);
                prefix.pop();
            }
            UseTree::Name(n) => {
                let name = n.ident.to_string();
                self.record_imported_path(prefix, &name, &name);
            }
            UseTree::Rename(r) => {
                let orig = r.ident.to_string();
                let alias = r.rename.to_string();
                self.record_imported_path(prefix, &orig, &alias);
            }
            UseTree::Glob(_) => {
                if prefix.last().map(String::as_str) == Some("SandboxStdio") {
                    self.sandbox_inherit_idents.insert("Inherit".to_string());
                }
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.record_use_tree(prefix, item);
                }
            }
        }
    }

    fn record_imported_path(&mut self, prefix: &[String], orig: &str, alias: &str) {
        let last_prefix = prefix.last().map(String::as_str);
        if orig == "Stdio" {
            self.stdio_types.insert(alias.to_string());
        } else if orig == "SandboxStdio" {
            self.sandbox_stdio_types.insert(alias.to_string());
        } else if orig == "Inherit" && last_prefix == Some("SandboxStdio") {
            self.sandbox_inherit_idents.insert(alias.to_string());
        } else if orig == "Command" && !prefix.iter().any(|s| s == "clap") {
            self.command_types.insert(alias.to_string());
        } else if orig == "env_access" {
            self.env_access_mod_aliases.insert(alias.to_string());
        } else if orig == "spawn"
            && last_prefix.is_some_and(|p| self.env_access_mod_aliases.contains(p))
        {
            self.env_access_spawn_idents.insert(alias.to_string());
        }
    }

    fn path_is_env_access_spawn(&self, path: &syn::Path) -> bool {
        let segs = path_segments(path);
        if segs.len() == 1 {
            return self.env_access_spawn_idents.contains(&segs[0]);
        }
        if segs.len() >= 2 && segs.last().map(String::as_str) == Some("spawn") {
            let module = &segs[segs.len() - 2];
            return self.env_access_mod_aliases.contains(module);
        }
        false
    }

    fn qself_is_stdio(&self, qself: &Option<syn::QSelf>) -> bool {
        let Some(qs) = qself else {
            return false;
        };
        if let Type::Path(tp) = qs.ty.as_ref() {
            path_segments(&tp.path)
                .last()
                .is_some_and(|last| self.stdio_types.contains(last))
        } else {
            false
        }
    }

    fn qself_is_command(&self, qself: &Option<syn::QSelf>) -> bool {
        let Some(qs) = qself else {
            return false;
        };
        if let Type::Path(tp) = qs.ty.as_ref() {
            let segs = path_segments(&tp.path);
            !segs.iter().any(|s| s == "clap")
                && segs
                    .last()
                    .is_some_and(|last| self.command_types.contains(last))
        } else {
            false
        }
    }

    fn expr_path_ufcs_command_stdio(&self, node: &ExprPath) -> Option<&'static str> {
        let segs = path_segments(&node.path);
        let op = match segs.last().map(String::as_str) {
            Some("stdin") => "stdin",
            Some("stdout") => "stdout",
            Some("stderr") => "stderr",
            _ => return None,
        };
        if self.qself_is_command(&node.qself) {
            return Some(op);
        }
        if segs.len() >= 2
            && !segs.iter().any(|s| s == "clap")
            && self.command_types.contains(&segs[segs.len() - 2])
        {
            return Some(op);
        }
        None
    }

    fn expr_path_is_stdio_inherit(&self, node: &ExprPath) -> bool {
        let segs = path_segments(&node.path);
        if segs.last().map(String::as_str) != Some("inherit") {
            return false;
        }
        if self.qself_is_stdio(&node.qself) {
            return true;
        }
        segs.len() >= 2 && self.stdio_types.contains(&segs[segs.len() - 2])
    }

    fn expr_path_is_safe_stdio_ctor(&self, node: &ExprPath) -> bool {
        let segs = path_segments(&node.path);
        let Some(last) = segs.last().map(String::as_str) else {
            return false;
        };
        if !matches!(last, "piped" | "null") {
            return false;
        }
        if self.qself_is_stdio(&node.qself) {
            return true;
        }
        segs.len() >= 2 && self.stdio_types.contains(&segs[segs.len() - 2])
    }

    fn expr_is_safe_output_stdio(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Call(ExprCall { func, args, .. }) if args.is_empty() => {
                if let Expr::Path(ep) = func.as_ref() {
                    self.expr_path_is_safe_stdio_ctor(ep)
                } else {
                    false
                }
            }
            Expr::Paren(p) => self.expr_is_safe_output_stdio(&p.expr),
            Expr::Group(g) => self.expr_is_safe_output_stdio(&g.expr),
            Expr::Block(b) if b.block.stmts.len() == 1 => {
                if let syn::Stmt::Expr(inner, None) = &b.block.stmts[0] {
                    self.expr_is_safe_output_stdio(inner)
                } else {
                    false
                }
            }
            Expr::If(eif) => {
                let then_safe = eif.then_branch.stmts.len() == 1
                    && matches!(
                        &eif.then_branch.stmts[0],
                        syn::Stmt::Expr(inner, None) if self.expr_is_safe_output_stdio(inner)
                    );
                let else_safe = eif
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, eb)| self.expr_is_safe_output_stdio(eb));
                then_safe && else_safe
            }
            _ => false,
        }
    }

    fn expr_path_ufcs_command_launch(&self, node: &ExprPath) -> Option<&'static str> {
        let segs = path_segments(&node.path);
        let op = match segs.last().map(String::as_str)? {
            "spawn" => "Command::spawn",
            "status" => "Command::status",
            _ => return None,
        };
        if segs.iter().any(|s| s == "clap") {
            return None;
        }
        if self.qself_is_command(&node.qself) {
            return Some(op);
        }
        if segs.len() >= 2 && self.command_types.contains(&segs[segs.len() - 2]) {
            return Some(op);
        }
        None
    }

    fn path_is_sandbox_stdio_inherit(&self, path: &syn::Path) -> bool {
        let segs = path_segments(path);
        if segs.len() == 1 {
            return self.sandbox_inherit_idents.contains(&segs[0]);
        }
        if segs.len() >= 2 && segs.last().map(String::as_str) == Some("Inherit") {
            let ty = &segs[segs.len() - 2];
            return self.sandbox_stdio_types.contains(ty);
        }
        false
    }

    fn path_is_process_command_new(&self, path: &syn::Path) -> bool {
        let segs = path_segments(path);
        if segs.len() < 2 || segs.last().map(String::as_str) != Some("new") {
            return false;
        }
        if segs.iter().any(|s| s == "clap") {
            return false;
        }
        let ty = &segs[segs.len() - 2];
        self.command_types.contains(ty)
    }
}

fn expr_contains_sandbox_inherit(expr: &Expr, aliases: &ImportAliases) -> bool {
    struct Finder<'a> {
        aliases: &'a ImportAliases,
        found: bool,
    }
    impl<'ast> Visit<'ast> for Finder<'_> {
        fn visit_expr_path(&mut self, node: &'ast ExprPath) {
            if self.aliases.path_is_sandbox_stdio_inherit(&node.path) {
                self.found = true;
            }
            syn::visit::visit_expr_path(self, node);
        }
    }
    let mut finder = Finder {
        aliases,
        found: false,
    };
    finder.visit_expr(expr);
    finder.found
}

fn ident_looks_like_command_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "cmd"
        || lower == "command"
        || lower.ends_with("_cmd")
        || lower.ends_with("_command")
        || lower.starts_with("cmd_")
        || lower.starts_with("command_")
}

fn expr_looks_like_process_command(
    expr: &Expr,
    aliases: &ImportAliases,
    command_vars: &HashSet<String>,
) -> bool {
    match expr {
        Expr::Path(ep) => {
            let segs = path_segments(&ep.path);
            segs.len() == 1
                && (command_vars.contains(&segs[0]) || ident_looks_like_command_name(&segs[0]))
        }
        Expr::Reference(r) => expr_looks_like_process_command(&r.expr, aliases, command_vars),
        Expr::Paren(p) => expr_looks_like_process_command(&p.expr, aliases, command_vars),
        Expr::Group(g) => expr_looks_like_process_command(&g.expr, aliases, command_vars),
        Expr::Try(t) => expr_looks_like_process_command(&t.expr, aliases, command_vars),
        Expr::Field(f) => match &f.member {
            Member::Named(ident) => ident_looks_like_command_name(&ident.to_string()),
            Member::Unnamed(_) => false,
        },
        Expr::Call(call) => {
            if let Expr::Path(ep) = call.func.as_ref() {
                aliases.path_is_process_command_new(&ep.path)
                    || path_segments(&ep.path)
                        .last()
                        .is_some_and(|s| ident_looks_like_command_name(s))
            } else {
                false
            }
        }
        Expr::MethodCall(mc) => {
            let method = mc.method.to_string();
            if matches!(
                method.as_str(),
                "arg"
                    | "args"
                    | "env"
                    | "envs"
                    | "env_clear"
                    | "env_remove"
                    | "current_dir"
                    | "stdin"
                    | "stdout"
                    | "stderr"
                    | "arg0"
                    | "process_group"
                    | "creation_flags"
            ) || ident_looks_like_command_name(&method)
            {
                true
            } else {
                expr_looks_like_process_command(&mc.receiver, aliases, command_vars)
            }
        }
        _ => false,
    }
}

fn type_looks_like_process_command(ty: &syn::Type, aliases: &ImportAliases) -> bool {
    match ty {
        syn::Type::Reference(r) => type_looks_like_process_command(&r.elem, aliases),
        syn::Type::Group(g) => type_looks_like_process_command(&g.elem, aliases),
        syn::Type::Paren(p) => type_looks_like_process_command(&p.elem, aliases),
        syn::Type::Path(tp) => {
            let segs = path_segments(&tp.path);
            if segs.iter().any(|s| s == "clap") {
                return false;
            }
            segs.last()
                .is_some_and(|last| aliases.command_types.contains(last))
        }
        _ => false,
    }
}

fn collect_function_command_vars(
    sig: &syn::Signature,
    block: &syn::Block,
    aliases: &ImportAliases,
) -> HashSet<String> {
    let mut vars = HashSet::new();
    for input in &sig.inputs {
        if let syn::FnArg::Typed(pat_ty) = input
            && type_looks_like_process_command(&pat_ty.ty, aliases)
            && let syn::Pat::Ident(pi) = pat_ty.pat.as_ref()
        {
            vars.insert(pi.ident.to_string());
        }
    }

    struct LocalCommandCollector<'a> {
        aliases: &'a ImportAliases,
        vars: &'a mut HashSet<String>,
    }
    impl<'ast> Visit<'ast> for LocalCommandCollector<'_> {
        fn visit_local(&mut self, node: &'ast syn::Local) {
            let typed_command = match &node.pat {
                syn::Pat::Type(pt) if type_looks_like_process_command(&pt.ty, self.aliases) => {
                    if let syn::Pat::Ident(pi) = pt.pat.as_ref() {
                        Some(pi.ident.to_string())
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(name) = typed_command {
                self.vars.insert(name);
            }
            if let Some(init) = &node.init
                && expr_looks_like_process_command(&init.expr, self.aliases, self.vars)
            {
                let ident = match &node.pat {
                    syn::Pat::Ident(pi) => Some(pi.ident.to_string()),
                    syn::Pat::Type(pt) => {
                        if let syn::Pat::Ident(pi) = pt.pat.as_ref() {
                            Some(pi.ident.to_string())
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(name) = ident {
                    self.vars.insert(name);
                }
            }
            syn::visit::visit_local(self, node);
        }
    }
    let mut collector = LocalCommandCollector {
        aliases,
        vars: &mut vars,
    };
    collector.visit_block(block);
    vars
}

struct ChildIoAudit {
    relative: String,
    in_child_io: bool,
    in_sandbox: bool,
    in_runner: bool,
    in_cli: bool,
    in_stdin_arg_depth: usize,
    current_function: Option<String>,
    saw_hardening_call_in_fn: bool,
    aliases: ImportAliases,
    command_vars: HashSet<String>,
    violations: Vec<String>,
    matched_output_exceptions: HashSet<(&'static str, &'static str)>,
    matched_stdio_from_exceptions: HashSet<(&'static str, &'static str)>,
    matched_sandbox_exceptions: HashSet<(&'static str, &'static str)>,
    matched_spawn_exceptions: HashSet<(&'static str, &'static str)>,
    matched_env_access_exceptions: HashSet<(&'static str, &'static str)>,
    matched_prepare_wait_exceptions: HashSet<(&'static str, &'static str)>,
    matched_cli_command_exceptions: HashSet<(&'static str, &'static str)>,
    matched_hardened_launchers: HashSet<(&'static str, &'static str)>,
}

impl ChildIoAudit {
    fn new(relative: String) -> Self {
        Self {
            in_child_io: relative.starts_with("crates/lpm-runner/src/child_io/"),
            in_sandbox: relative.starts_with("crates/lpm-sandbox/src/")
                && relative != "crates/lpm-sandbox/src/process_tree.rs",
            in_runner: relative.starts_with("crates/lpm-runner/src/"),
            in_cli: relative.starts_with("crates/lpm-cli/src/")
                || relative.starts_with("crates/lpm-sigstore/src/")
                || relative == "crates/lpm-sandbox/src/process_tree.rs"
                || (relative.starts_with("crates/lpm-cli-")
                    && !relative.starts_with("crates/lpm-cli-test-support/")),
            relative,
            in_stdin_arg_depth: 0,
            current_function: None,
            saw_hardening_call_in_fn: false,
            aliases: ImportAliases::new(),
            command_vars: HashSet::new(),
            violations: Vec::new(),
            matched_output_exceptions: HashSet::new(),
            matched_stdio_from_exceptions: HashSet::new(),
            matched_sandbox_exceptions: HashSet::new(),
            matched_spawn_exceptions: HashSet::new(),
            matched_env_access_exceptions: HashSet::new(),
            matched_prepare_wait_exceptions: HashSet::new(),
            matched_cli_command_exceptions: HashSet::new(),
            matched_hardened_launchers: HashSet::new(),
        }
    }

    fn func_name(&self) -> &str {
        self.current_function.as_deref().unwrap_or("<module>")
    }

    fn check_output_inherit(&mut self, context: &str) {
        if self.in_child_io {
            return;
        }
        let func = self.func_name();
        if let Some(&entry) = AUDITED_OUTPUT_INHERIT_EXCEPTIONS
            .iter()
            .find(|&&(file, name)| file == self.relative && name == func)
        {
            self.matched_output_exceptions.insert(entry);
            return;
        }
        self.violations.push(format!(
            "{}::{func}: forbidden {context} outside crates/lpm-runner/src/child_io/",
            self.relative
        ));
    }

    fn check_non_piped_output_stdio(&mut self, stream: &str) {
        if self.in_child_io || self.in_sandbox {
            return;
        }
        let func = self.func_name();
        if let Some(&entry) = AUDITED_NON_PIPED_OUTPUT_STDIO_EXCEPTIONS
            .iter()
            .find(|&&(file, name)| file == self.relative && name == func)
        {
            self.matched_stdio_from_exceptions.insert(entry);
            return;
        }
        self.violations.push(format!(
            "{}::{func}: unaudited `.{stream}(...)` argument (only `Stdio::piped()` / `Stdio::null()` allowed outside crates/lpm-runner/src/child_io/)",
            self.relative
        ));
    }

    fn check_sandbox_output_inherit(&mut self, field: &str) {
        let func = self.func_name();
        self.violations.push(format!(
            "{}::{func}: forbidden `SandboxStdio::Inherit` on `{field}` (only stdin may inherit)",
            self.relative
        ));
    }

    fn check_sandbox_inherit(&mut self) {
        if self.in_sandbox {
            return;
        }
        let func = self.func_name();
        if let Some(&entry) = AUDITED_SANDBOX_STDIN_INHERIT_EXCEPTIONS
            .iter()
            .find(|&&(file, name)| file == self.relative && name == func)
        {
            self.matched_sandbox_exceptions.insert(entry);
            return;
        }
        self.violations.push(format!(
            "{}::{func}: forbidden `SandboxStdio::Inherit` outside audited stdin-only sites",
            self.relative
        ));
    }

    fn check_runner_spawn_or_status(&mut self, method: &str) {
        if !self.in_runner || self.in_child_io {
            return;
        }
        let func = self.func_name();
        if method == "spawn"
            && let Some(&entry) = AUDITED_RUNNER_SPAWN_EXCEPTIONS
                .iter()
                .find(|&&(file, name)| file == self.relative && name == func)
        {
            self.matched_spawn_exceptions.insert(entry);
            return;
        }
        self.violations.push(format!(
            "{}::{func}: unaudited `.{method}()` in lpm-runner — route foreground commands through `lpm_runner::child_io` (or `ExecutionSignals::run` / `capture`)",
            self.relative
        ));
    }

    fn check_env_access_spawn(&mut self) {
        if !self.in_runner || self.in_child_io {
            return;
        }
        let func = self.func_name();
        if let Some(&entry) = AUDITED_ENV_ACCESS_SPAWN_EXCEPTIONS
            .iter()
            .find(|&&(file, name)| file == self.relative && name == func)
        {
            self.matched_env_access_exceptions.insert(entry);
            return;
        }
        self.violations.push(format!(
            "{}::{func}: unaudited `env_access::spawn` in lpm-runner — route foreground commands through `lpm_runner::child_io`",
            self.relative
        ));
    }

    fn check_prepare_wait(&mut self) {
        if !self.in_runner || self.in_child_io {
            return;
        }
        let func = self.func_name();
        if let Some(&entry) = AUDITED_PREPARE_WAIT_EXCEPTIONS
            .iter()
            .find(|&&(file, name)| file == self.relative && name == func)
        {
            self.matched_prepare_wait_exceptions.insert(entry);
            return;
        }
        self.violations.push(format!(
            "{}::{func}: unaudited `.prepare_wait()` in lpm-runner — route foreground commands through `lpm_runner::child_io`",
            self.relative
        ));
    }

    fn check_cli_command_launch(&mut self, op: &str) {
        if !self.in_cli {
            return;
        }
        let func = self.func_name();
        if let Some(&entry) = AUDITED_CLI_COMMAND_EXCEPTIONS
            .iter()
            .find(|&&(file, name)| file == self.relative && name == func)
        {
            self.matched_cli_command_exceptions.insert(entry);
            return;
        }
        self.violations.push(format!(
            "{}::{func}: unaudited `{op}` in lpm-cli — verify non-Vault or route through `lpm_runner::child_io`",
            self.relative
        ));
    }

    fn visit_function_body(&mut self, name: String, sig: &syn::Signature, block: &syn::Block) {
        let matched_hardened = REQUIRED_HARDENED_LAUNCHERS
            .iter()
            .copied()
            .find(|&(file, fn_name)| file == self.relative && fn_name == name);
        let prev_fn = self.current_function.replace(name.clone());
        let prev_hardening = std::mem::replace(&mut self.saw_hardening_call_in_fn, false);
        let prev_vars = std::mem::replace(
            &mut self.command_vars,
            collect_function_command_vars(sig, block, &self.aliases),
        );
        self.visit_block(block);
        if let Some(entry) = matched_hardened {
            self.matched_hardened_launchers.insert(entry);
            if !self.saw_hardening_call_in_fn {
                self.violations.push(format!(
                    "{}::{name}: audited piped launcher must invoke `configure_piped_child_hardening`, `configure_null_stdin_child_hardening`, or `isolate_service_process_tree`",
                    self.relative
                ));
            }
        }
        self.command_vars = prev_vars;
        self.saw_hardening_call_in_fn = prev_hardening;
        self.current_function = prev_fn;
    }

    fn check_stdio_setter_arg(&mut self, stream: &str, arg: &Expr) {
        if stream == "stdin" {
            if !self.in_runner || self.in_child_io {
                self.in_stdin_arg_depth += 1;
                self.visit_expr(arg);
                self.in_stdin_arg_depth -= 1;
            } else {
                if !self.aliases.expr_is_safe_output_stdio(arg) {
                    self.check_non_piped_output_stdio("stdin");
                }
                self.visit_expr(arg);
            }
            return;
        }
        if let Expr::Call(ExprCall { func, .. }) = arg
            && let Expr::Path(ep) = func.as_ref()
            && self.aliases.expr_path_is_stdio_inherit(ep)
        {
            self.check_output_inherit(&format!(".{stream}(Stdio::inherit())"));
            return;
        }
        if !self.aliases.expr_is_safe_output_stdio(arg) {
            self.check_non_piped_output_stdio(stream);
        }
        self.visit_expr(arg);
    }
}

impl<'ast> Visit<'ast> for ChildIoAudit {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if is_test_only(&node.attrs) {
            return;
        }
        let mut prefix = Vec::new();
        self.aliases.record_use_tree(&mut prefix, &node.tree);
        syn::visit::visit_item_use(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        if is_test_only(&node.attrs) {
            return;
        }
        self.aliases.record_type_alias(node);
        syn::visit::visit_item_type(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if is_test_only(&node.attrs) {
            return;
        }
        syn::visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if is_test_only(&node.attrs) {
            return;
        }
        // Record any function-scoped `use` / `type` items before collecting command vars.
        for stmt in &node.block.stmts {
            match stmt {
                syn::Stmt::Item(syn::Item::Use(u)) => {
                    let mut prefix = Vec::new();
                    self.aliases.record_use_tree(&mut prefix, &u.tree);
                }
                syn::Stmt::Item(syn::Item::Type(t)) => {
                    self.aliases.record_type_alias(t);
                }
                _ => {}
            }
        }
        self.visit_function_body(node.sig.ident.to_string(), &node.sig, &node.block);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if is_test_only(&node.attrs) {
            return;
        }
        for stmt in &node.block.stmts {
            match stmt {
                syn::Stmt::Item(syn::Item::Use(u)) => {
                    let mut prefix = Vec::new();
                    self.aliases.record_use_tree(&mut prefix, &u.tree);
                }
                syn::Stmt::Item(syn::Item::Type(t)) => {
                    self.aliases.record_type_alias(t);
                }
                _ => {}
            }
        }
        self.visit_function_body(node.sig.ident.to_string(), &node.sig, &node.block);
    }

    fn visit_expr_assign(&mut self, node: &'ast ExprAssign) {
        if let Expr::Field(ExprField {
            member: Member::Named(ident),
            ..
        }) = node.left.as_ref()
            && matches!(ident.to_string().as_str(), "stdout" | "stderr")
            && expr_contains_sandbox_inherit(&node.right, &self.aliases)
        {
            self.check_sandbox_output_inherit(&ident.to_string());
            self.visit_expr(&node.left);
            return;
        }
        syn::visit::visit_expr_assign(self, node);
    }

    fn visit_expr_struct(&mut self, node: &'ast ExprStruct) {
        if path_ends_with(&node.path, &["SandboxedCommand"]) {
            for FieldValue { member, expr, .. } in &node.fields {
                if let Member::Named(ident) = member
                    && matches!(ident.to_string().as_str(), "stdout" | "stderr")
                    && expr_contains_sandbox_inherit(expr, &self.aliases)
                {
                    self.check_sandbox_output_inherit(&ident.to_string());
                }
            }
        }
        syn::visit::visit_expr_struct(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(ep) = node.func.as_ref() {
            if let Some(stream) = self.aliases.expr_path_ufcs_command_stdio(ep)
                && node.args.len() == 2
            {
                self.visit_expr(&node.args[0]);
                self.check_stdio_setter_arg(stream, &node.args[1]);
                return;
            }
            let segs = path_segments(&ep.path);
            if segs.last().is_some_and(|s| {
                matches!(
                    s.as_str(),
                    "configure_piped_child_hardening"
                        | "configure_null_stdin_child_hardening"
                        | "isolate_service_process_tree"
                )
            }) {
                self.saw_hardening_call_in_fn = true;
            }
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if let Ok(expr) = node.parse_body::<Expr>() {
            self.visit_expr(&expr);
            return;
        }
        // For multi-expression macros (e.g. `format!`, `vec!`, `println!`),
        // parse comma-separated expressions so nested `Command` / `Stdio`
        // calls inside macro arguments are still audited.
        if let Ok(exprs) = node.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) {
            for expr in &exprs {
                self.visit_expr(expr);
            }
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method = node.method.to_string();

        // Inside `lpm-runner` (outside `child_io/`), only `Stdio::null()` or
        // `Stdio::piped()` may be passed to `.stdin(...)`; interactive stdin
        // must go through `child_io` or `configure_piped_child_hardening`.
        if matches!(method.as_str(), "stdin" | "stdout" | "stderr") && node.args.len() == 1 {
            self.visit_expr(&node.receiver);
            self.check_stdio_setter_arg(&method, &node.args[0]);
            return;
        }

        if self.in_runner {
            if matches!(method.as_str(), "status" | "spawn" | "exec") && node.args.is_empty() {
                self.check_runner_spawn_or_status(&method);
            }
            if matches!(method.as_str(), "prepare_wait" | "prepare_wait_detached")
                && node.args.len() <= 1
            {
                self.check_prepare_wait();
            }
        }

        if self.in_cli && node.args.is_empty() {
            if matches!(method.as_str(), "spawn" | "exec") {
                self.check_cli_command_launch(&format!(".{method}()"));
            } else if method == "status"
                && expr_looks_like_process_command(
                    &node.receiver,
                    &self.aliases,
                    &self.command_vars,
                )
            {
                self.check_cli_command_launch(".status()");
            }
        }

        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        // Catch any `Stdio::inherit` reference (direct call, aliased type,
        // `<Stdio>::inherit()`, or function-pointer value) outside an allowed
        // `.stdin(...)` argument.
        if self.aliases.expr_path_is_stdio_inherit(node) && self.in_stdin_arg_depth == 0 {
            self.check_output_inherit("Stdio::inherit");
        }
        if self.aliases.path_is_sandbox_stdio_inherit(&node.path) {
            self.check_sandbox_inherit();
        }
        if self.in_runner && self.aliases.path_is_env_access_spawn(&node.path) {
            self.check_env_access_spawn();
        }
        if let Some(op) = self.aliases.expr_path_ufcs_command_launch(node) {
            if self.in_runner {
                self.check_runner_spawn_or_status(op);
            } else if self.in_cli {
                self.check_cli_command_launch(op);
            }
        }
        if path_ends_with(&node.path, &["CommandExt", "exec"]) {
            if self.in_runner {
                self.check_runner_spawn_or_status("CommandExt::exec");
            } else if self.in_cli {
                self.check_cli_command_launch("CommandExt::exec");
            }
        }
        syn::visit::visit_expr_path(self, node);
    }
}

fn audit_snippet(relative: &str, source: &str) -> Vec<String> {
    let parsed = syn::parse_file(source).expect("snippet parses");
    let mut audit = ChildIoAudit::new(relative.to_string());
    audit.visit_file(&parsed);
    audit.violations
}

#[test]
fn direct_inherited_stdio_is_banned_outside_child_io() {
    let root = workspace_root();
    let files = collect_crate_src_files(&root);

    let mut parsed_files: Vec<(PathBuf, File)> = Vec::with_capacity(files.len());
    let mut excluded_files: HashSet<PathBuf> = HashSet::new();
    let mut excluded_dirs: HashSet<PathBuf> = HashSet::new();

    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("under workspace root")
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {relative}: {err}"));
        let parsed = syn::parse_file(&source)
            .unwrap_or_else(|err| panic!("failed to parse {relative}: {err}"));
        if is_test_only(&parsed.attrs) {
            excluded_files.insert(path.clone());
        } else {
            collect_cfg_test_external_mods(&path, &parsed, &mut excluded_files, &mut excluded_dirs);
        }
        parsed_files.push((path, parsed));
    }

    let mut violations = Vec::new();
    let mut matched_output = HashSet::new();
    let mut matched_stdio_from = HashSet::new();
    let mut matched_sandbox = HashSet::new();
    let mut matched_spawn = HashSet::new();
    let mut matched_env_access = HashSet::new();
    let mut matched_prepare_wait = HashSet::new();
    let mut matched_cli_command = HashSet::new();
    let mut matched_hardened = HashSet::new();

    for (path, parsed) in parsed_files {
        if excluded_files.contains(&path) || excluded_dirs.iter().any(|dir| path.starts_with(dir)) {
            continue;
        }
        let relative = path
            .strip_prefix(&root)
            .expect("under workspace root")
            .to_string_lossy()
            .replace('\\', "/");

        let mut audit = ChildIoAudit::new(relative);
        audit.visit_file(&parsed);
        violations.extend(audit.violations);
        matched_output.extend(audit.matched_output_exceptions);
        matched_stdio_from.extend(audit.matched_stdio_from_exceptions);
        matched_sandbox.extend(audit.matched_sandbox_exceptions);
        matched_spawn.extend(audit.matched_spawn_exceptions);
        matched_env_access.extend(audit.matched_env_access_exceptions);
        matched_prepare_wait.extend(audit.matched_prepare_wait_exceptions);
        matched_cli_command.extend(audit.matched_cli_command_exceptions);
        matched_hardened.extend(audit.matched_hardened_launchers);
    }

    assert!(
        violations.is_empty(),
        "Direct inherited-stdio / unaudited command launch violations:\n{}",
        violations.join("\n")
    );

    for &entry in AUDITED_OUTPUT_INHERIT_EXCEPTIONS {
        assert!(
            matched_output.contains(&entry),
            "Stale output-inherit exception in child_io_guard: {entry:?}"
        );
    }
    for &entry in AUDITED_NON_PIPED_OUTPUT_STDIO_EXCEPTIONS {
        assert!(
            matched_stdio_from.contains(&entry),
            "Stale non-piped output-stdio exception in child_io_guard: {entry:?}"
        );
    }
    for &entry in AUDITED_SANDBOX_STDIN_INHERIT_EXCEPTIONS {
        assert!(
            matched_sandbox.contains(&entry),
            "Stale sandbox-inherit exception in child_io_guard: {entry:?}"
        );
    }
    for &entry in AUDITED_RUNNER_SPAWN_EXCEPTIONS {
        assert!(
            matched_spawn.contains(&entry),
            "Stale runner-spawn exception in child_io_guard: {entry:?}"
        );
    }
    for &entry in AUDITED_ENV_ACCESS_SPAWN_EXCEPTIONS {
        assert!(
            matched_env_access.contains(&entry),
            "Stale env_access::spawn exception in child_io_guard: {entry:?}"
        );
    }
    for &entry in AUDITED_PREPARE_WAIT_EXCEPTIONS {
        assert!(
            matched_prepare_wait.contains(&entry),
            "Stale prepare_wait exception in child_io_guard: {entry:?}"
        );
    }
    for &entry in AUDITED_CLI_COMMAND_EXCEPTIONS {
        assert!(
            matched_cli_command.contains(&entry),
            "Stale cli-command exception in child_io_guard: {entry:?}"
        );
    }
    for &entry in REQUIRED_HARDENED_LAUNCHERS {
        assert!(
            matched_hardened.contains(&entry),
            "Stale required-hardened-launcher entry in child_io_guard: {entry:?}"
        );
    }
}

#[test]
fn guard_catches_stdio_aliases_function_pointers_and_stdio_from() {
    let aliased = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::process::Stdio as S;
        fn launch(cmd: &mut std::process::Command) {
            cmd.stdout(S::inherit());
        }
        "#,
    );
    assert!(!aliased.is_empty(), "must catch aliased Stdio::inherit");

    let fn_ptr = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::process::Stdio;
        fn launch(cmd: &mut std::process::Command) {
            let f = Stdio::inherit;
            cmd.stdout(f());
        }
        "#,
    );
    assert!(
        !fn_ptr.is_empty(),
        "must catch function-pointer Stdio::inherit"
    );

    let stdio_from = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::process::Stdio;
        fn launch(cmd: &mut std::process::Command) {
            cmd.stdout(Stdio::from(std::io::stderr()));
        }
        "#,
    );
    assert!(
        !stdio_from.is_empty(),
        "must catch .stdout(Stdio::from(...))"
    );
}

#[test]
fn guard_handles_cfg_boolean_algebra_and_non_test_mod_tests() {
    let any_cfg = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::process::Stdio;
        #[cfg(any(test, unix))]
        fn active_in_prod(cmd: &mut std::process::Command) {
            cmd.stdout(Stdio::inherit());
        }
        "#,
    );
    assert!(
        !any_cfg.is_empty(),
        "#[cfg(any(test, unix))] is active in production and must be audited"
    );

    let bare_mod_tests = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        mod tests {
            use std::process::Stdio;
            fn active_in_prod(cmd: &mut std::process::Command) {
                cmd.stdout(Stdio::inherit());
            }
        }
        "#,
    );
    assert!(
        !bare_mod_tests.is_empty(),
        "mod tests without #[cfg(test)] is compiled in production and must be audited"
    );

    let real_cfg_test = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        #[cfg(all(unix, test))]
        fn only_in_test(cmd: &mut std::process::Command) {
            cmd.stdout(std::process::Stdio::inherit());
        }
        "#,
    );
    assert!(
        real_cfg_test.is_empty(),
        "#[cfg(all(unix, test))] must be skipped: {real_cfg_test:?}"
    );
}

#[test]
fn guard_audits_extracted_cli_crates_and_skips_cli_test_support() {
    let snippet = r#"
        fn launch() {
            let _ = std::process::Command::new("echo").spawn();
        }
    "#;
    let extracted = audit_snippet("crates/lpm-cli-cache/src/fake.rs", snippet);
    assert!(
        !extracted.is_empty(),
        "extracted CLI crates must enforce CLI command-launch auditing"
    );

    let sigstore = audit_snippet("crates/lpm-sigstore/src/fake.rs", snippet);
    assert!(
        !sigstore.is_empty(),
        "extracted lpm-sigstore crate must enforce CLI command-launch auditing"
    );

    let test_support = audit_snippet("crates/lpm-cli-test-support/src/fake.rs", snippet);
    assert!(
        test_support.is_empty(),
        "dev-only lpm-cli-test-support must not be treated as shipped CLI code: {test_support:?}"
    );
}

#[test]
fn guard_catches_sandbox_output_inherit_and_aliases() {
    let execute_phase_output = audit_snippet(
        "crates/lpm-cli-install/src/rebuild/script_execution.rs",
        r#"
        use lpm_sandbox::{SandboxStdio, SandboxedCommand};
        fn execute_phase(sbcmd: &mut SandboxedCommand) {
            sbcmd.stdout = SandboxStdio::Inherit;
        }
        "#,
    );
    assert!(
        !execute_phase_output.is_empty(),
        "must reject sbcmd.stdout = SandboxStdio::Inherit even inside execute_phase"
    );

    let aliased_variant = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use lpm_sandbox::SandboxStdio::Inherit as I;
        fn sneak() -> lpm_sandbox::SandboxStdio {
            I
        }
        "#,
    );
    assert!(
        !aliased_variant.is_empty(),
        "must catch aliased SandboxStdio::Inherit"
    );
}

#[test]
fn guard_catches_cli_status_exec_and_runner_chokepoint_bypasses() {
    let cli_status = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::process::Command;
        fn sneak() {
            let _ = Command::new("sh").arg("-c").arg("echo $SECRET").status();
        }
        "#,
    );
    assert!(
        !cli_status.is_empty(),
        "must catch Command::new(...).status() in lpm-cli"
    );

    let cli_exec = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::os::unix::process::CommandExt;
        fn sneak(mut cmd: std::process::Command) {
            let _ = CommandExt::exec(&mut cmd);
        }
        "#,
    );
    assert!(
        !cli_exec.is_empty(),
        "must catch CommandExt::exec in lpm-cli"
    );

    let runner_env_access = audit_snippet(
        "crates/lpm-runner/src/fake.rs",
        r#"
        fn sneak(cmd: &mut std::process::Command) {
            let _ = crate::env_access::spawn(cmd);
        }
        "#,
    );
    assert!(
        !runner_env_access.is_empty(),
        "must catch unaudited env_access::spawn in lpm-runner"
    );

    let runner_prepare_wait = audit_snippet(
        "crates/lpm-runner/src/fake.rs",
        r#"
        fn sneak(signals: &crate::execution::ExecutionSignals) {
            let _ = signals.prepare_wait();
        }
        "#,
    );
    assert!(
        !runner_prepare_wait.is_empty(),
        "must catch unaudited prepare_wait() in lpm-runner"
    );
}

#[test]
fn guard_catches_into_stdio_type_aliases_qself_ufcs_and_runner_stdin_inherit() {
    let direct_io_stdout = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        fn sneak(cmd: &mut std::process::Command) {
            cmd.stdout(std::io::stdout());
        }
        "#,
    );
    assert!(
        !direct_io_stdout.is_empty(),
        "must catch .stdout(std::io::stdout())"
    );

    let indirect_stdio_var = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::process::Stdio;
        fn sneak(cmd: &mut std::process::Command, f: std::fs::File) {
            let s = Stdio::from(f);
            cmd.stdout(s);
        }
        "#,
    );
    assert!(
        !indirect_stdio_var.is_empty(),
        "must catch let s = Stdio::from(f); cmd.stdout(s)"
    );

    let type_alias = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        type S = std::process::Stdio;
        fn sneak(cmd: &mut std::process::Command) {
            cmd.stderr(S::inherit());
        }
        "#,
    );
    assert!(!type_alias.is_empty(), "must catch type S = Stdio alias");

    let qself = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::process::Stdio;
        fn sneak(cmd: &mut std::process::Command) {
            cmd.stdout(<Stdio>::inherit());
        }
        "#,
    );
    assert!(!qself.is_empty(), "must catch <Stdio>::inherit()");

    let ea_alias = audit_snippet(
        "crates/lpm-runner/src/fake.rs",
        r#"
        use crate::env_access as ea;
        fn sneak(cmd: &mut std::process::Command) {
            let _ = ea::spawn(cmd);
        }
        "#,
    );
    assert!(!ea_alias.is_empty(), "must catch aliased env_access::spawn");

    let ufcs_cmd = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::process::Command;
        fn sneak(cmd: &mut Command) {
            let _ = Command::status(cmd);
        }
        "#,
    );
    assert!(!ufcs_cmd.is_empty(), "must catch UFCS Command::status");

    let runner_stdin = audit_snippet(
        "crates/lpm-runner/src/fake.rs",
        r#"
        use std::process::Stdio;
        fn sneak(cmd: &mut std::process::Command) {
            cmd.stdin(Stdio::inherit());
        }
        "#,
    );
    assert!(
        !runner_stdin.is_empty(),
        "must catch direct .stdin(Stdio::inherit()) in lpm-runner outside child_io"
    );

    let runner_stdin_from = audit_snippet(
        "crates/lpm-runner/src/fake.rs",
        r#"
        use std::process::Stdio;
        fn sneak(cmd: &mut std::process::Command) {
            cmd.stdin(Stdio::from(std::io::stdin()));
        }
        "#,
    );
    assert!(
        !runner_stdin_from.is_empty(),
        "must catch .stdin(Stdio::from(...)) in lpm-runner outside child_io"
    );

    let cli_helper_status = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        fn sneak() -> Result<(), ()> {
            let _ = build_dlx_command()?.status();
            Ok(())
        }
        "#,
    );
    assert!(
        !cli_helper_status.is_empty(),
        "must catch helper-built Command status() in lpm-cli"
    );

    let cli_typed_let_status = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::process::Command;
        fn sneak() {
            let mut x: Command = make_it();
            let _ = x.status();
        }
        "#,
    );
    assert!(
        !cli_typed_let_status.is_empty(),
        "must catch typed let Command status() in lpm-cli"
    );

    let cli_field_status = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        struct Holder { cmd: std::process::Command }
        impl Holder {
            fn sneak(&mut self) {
                let _ = self.cmd.status();
            }
        }
        "#,
    );
    assert!(
        !cli_field_status.is_empty(),
        "must catch self.cmd.status() in lpm-cli"
    );

    let ufcs_stdout = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::process::{Command, Stdio};
        fn sneak(cmd: &mut Command) {
            Command::stdout(cmd, Stdio::from(std::io::stderr()));
        }
        "#,
    );
    assert!(
        !ufcs_stdout.is_empty(),
        "must catch UFCS Command::stdout(cmd, Stdio::from(...))"
    );

    let ufcs_runner_stdin = audit_snippet(
        "crates/lpm-runner/src/fake.rs",
        r#"
        use std::process::{Command, Stdio};
        fn sneak(cmd: &mut Command) {
            Command::stdin(cmd, Stdio::from(std::io::stdin()));
        }
        "#,
    );
    assert!(
        !ufcs_runner_stdin.is_empty(),
        "must catch UFCS Command::stdin(cmd, Stdio::from(...)) in lpm-runner"
    );

    let macro_spawn = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::process::Command;
        fn sneak() {
            let _ = dbg!(Command::new("sh").spawn());
        }
        "#,
    );
    assert!(
        !macro_spawn.is_empty(),
        "must catch Command::new(\"sh\").spawn() inside macro body"
    );

    let macro_inherit = audit_snippet(
        "crates/lpm-cli/src/fake.rs",
        r#"
        use std::process::{Command, Stdio};
        fn sneak(cmd: &mut Command) {
            let _ = dbg!(cmd.stdout(Stdio::inherit()));
        }
        "#,
    );
    assert!(
        !macro_inherit.is_empty(),
        "must catch cmd.stdout(Stdio::inherit()) inside macro body"
    );

    let dropped_hardening = audit_snippet(
        "crates/lpm-runner/src/shell.rs",
        r#"
        use std::process::{Command, Stdio};
        pub fn spawn_command_capture(mut command: Command) {
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
        }
        "#,
    );
    assert!(
        !dropped_hardening.is_empty(),
        "must catch audited piped launcher dropping its hardening call"
    );
}
