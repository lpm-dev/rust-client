//! AST source guard preventing direct inherited-stdio child launches outside
//! `lpm_runner::child_io`.
//!
//! Any child process that may receive Vault environment values must route
//! inherited stdout/stderr through `lpm_runner::child_io` (fast path when no
//! masking patterns are active, PTY/pipe interposer when active). Direct
//! `Stdio::inherit()` on output streams, `SandboxStdio::Inherit` on output
//! streams, or unaudited `Command::status()` / `Command::spawn()` calls in
//! `lpm-runner` fail this guard unless explicitly audited as non-Vault helpers.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use syn::visit::Visit;
use syn::{Attribute, Expr, ExprCall, ExprMethodCall, ExprPath, ImplItemFn, ItemFn, ItemMod};

const AUDITED_OUTPUT_INHERIT_EXCEPTIONS: &[(&str, &str)] = &[
    // OS certificate trust-store installer (`security` / `sudo`), no Vault env.
    (
        "crates/lpm-cert/src/trust.rs",
        "run_interactive_trust_command",
    ),
    // `swift package-registry login`, no project Vault env.
    (
        "crates/lpm-cli/src/commands/swift_registry.rs",
        "run_swift_login",
    ),
    // Conversion from `SandboxStdio` enum (checked separately by `SandboxStdio::Inherit` rule).
    ("crates/lpm-sandbox/src/lib.rs", "from"),
];

const AUDITED_SANDBOX_STDIN_INHERIT_EXCEPTIONS: &[(&str, &str)] = &[
    // Lifecycle script sandbox uses `SandboxStdio::Piped` for stdout/stderr and
    // inherits stdin only when running interactively.
    (
        "crates/lpm-cli/src/commands/rebuild/script_execution.rs",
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

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonical workspace root")
}

fn collect_rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "target" | "tests" | "benches" | "examples" | "fuzz") {
                continue;
            }
            collect_rust_sources(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "test_support.rs" || name.ends_with("_tests.rs") {
                continue;
            }
            out.push(path);
        }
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
            syn::Meta::List(list) => {
                let tokens = list.tokens.to_string();
                tokens == "test" || tokens.starts_with("all(test") || tokens.contains(" test,")
            }
            _ => false,
        }
    })
}

fn path_ends_with(path: &syn::Path, suffix: &[&str]) -> bool {
    let segs: Vec<String> = path
        .segments
        .iter()
        .map(|seg| seg.ident.to_string())
        .collect();
    if segs.len() < suffix.len() {
        return false;
    }
    segs[segs.len() - suffix.len()..]
        .iter()
        .zip(suffix.iter())
        .all(|(a, b)| a == b)
}

fn expr_is_stdio_inherit_call(expr: &Expr) -> bool {
    let Expr::Call(ExprCall { func, .. }) = expr else {
        return false;
    };
    let Expr::Path(ExprPath { path, .. }) = func.as_ref() else {
        return false;
    };
    path_ends_with(path, &["Stdio", "inherit"])
}

fn expr_is_sandbox_stdio_inherit(expr: &Expr) -> bool {
    let Expr::Path(ExprPath { path, .. }) = expr else {
        return false;
    };
    path_ends_with(path, &["SandboxStdio", "Inherit"])
}

struct ChildIoAudit {
    relative: String,
    in_child_io: bool,
    in_sandbox: bool,
    in_runner: bool,
    current_function: Option<String>,
    violations: Vec<String>,
    matched_output_exceptions: HashSet<(&'static str, &'static str)>,
    matched_sandbox_exceptions: HashSet<(&'static str, &'static str)>,
    matched_spawn_exceptions: HashSet<(&'static str, &'static str)>,
}

impl ChildIoAudit {
    fn check_output_inherit(&mut self, context: &str) {
        if self.in_child_io {
            return;
        }
        let func = self.current_function.as_deref().unwrap_or("<module>");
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

    fn check_sandbox_inherit(&mut self) {
        if self.in_sandbox {
            return;
        }
        let func = self.current_function.as_deref().unwrap_or("<module>");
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
        let func = self.current_function.as_deref().unwrap_or("<module>");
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
}

impl<'ast> Visit<'ast> for ChildIoAudit {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if is_test_only(&node.attrs) || node.ident == "tests" {
            return;
        }
        syn::visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if is_test_only(&node.attrs) {
            return;
        }
        let prev = self.current_function.replace(node.sig.ident.to_string());
        syn::visit::visit_item_fn(self, node);
        self.current_function = prev;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if is_test_only(&node.attrs) {
            return;
        }
        let prev = self.current_function.replace(node.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, node);
        self.current_function = prev;
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method = node.method.to_string();

        // `.stdin(Stdio::inherit())` is allowed on piped-output commands, so
        // skip descending into its `Stdio::inherit()` argument while still
        // visiting the receiver chain (which may contain `.stdout(...)`).
        if method == "stdin" && node.args.len() == 1 && expr_is_stdio_inherit_call(&node.args[0]) {
            self.visit_expr(&node.receiver);
            return;
        }

        if matches!(method.as_str(), "stdout" | "stderr")
            && node.args.len() == 1
            && expr_is_stdio_inherit_call(&node.args[0])
        {
            self.check_output_inherit(&format!(".{method}(Stdio::inherit())"));
            self.visit_expr(&node.receiver);
            return;
        }

        if self.in_runner && matches!(method.as_str(), "status" | "spawn") && node.args.is_empty() {
            self.check_runner_spawn_or_status(&method);
        }

        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        // Catch any bare `Stdio::inherit()` not directly inside `.stdin(...)`
        // (prevents smuggling `let s = Stdio::inherit(); cmd.stdout(s);`).
        if let Expr::Path(ExprPath { path, .. }) = node.func.as_ref()
            && path_ends_with(path, &["Stdio", "inherit"])
        {
            self.check_output_inherit("Stdio::inherit()");
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if expr_is_sandbox_stdio_inherit(node) {
            self.check_sandbox_inherit();
            return;
        }
        syn::visit::visit_expr(self, node);
    }
}

#[test]
fn direct_inherited_stdio_is_banned_outside_child_io() {
    let root = workspace_root();
    let mut files = Vec::new();
    collect_rust_sources(&root.join("crates"), &mut files);
    files.sort();

    let mut violations = Vec::new();
    let mut matched_output = HashSet::new();
    let mut matched_sandbox = HashSet::new();
    let mut matched_spawn = HashSet::new();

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

        let mut audit = ChildIoAudit {
            in_child_io: relative.starts_with("crates/lpm-runner/src/child_io/"),
            in_sandbox: relative.starts_with("crates/lpm-sandbox/src/"),
            in_runner: relative.starts_with("crates/lpm-runner/src/"),
            relative,
            current_function: None,
            violations: Vec::new(),
            matched_output_exceptions: HashSet::new(),
            matched_sandbox_exceptions: HashSet::new(),
            matched_spawn_exceptions: HashSet::new(),
        };
        audit.visit_file(&parsed);
        violations.extend(audit.violations);
        matched_output.extend(audit.matched_output_exceptions);
        matched_sandbox.extend(audit.matched_sandbox_exceptions);
        matched_spawn.extend(audit.matched_spawn_exceptions);
    }

    assert!(
        violations.is_empty(),
        "Direct inherited-stdio / unaudited runner spawn violations:\n{}",
        violations.join("\n")
    );

    for &entry in AUDITED_OUTPUT_INHERIT_EXCEPTIONS {
        assert!(
            matched_output.contains(&entry),
            "Stale output-inherit exception in child_io_guard: {entry:?}"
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
}
