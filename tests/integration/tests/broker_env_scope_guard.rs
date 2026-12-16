//! AST source guard enforcing typed broker environment-scoping, lock-release,
//! and release-security invariants across `lpm-vault`, `lpm-cli`,
//! `lpm-broker-protocol`, and `lpm-broker-client`.
//!
//! Specifically enforces:
//! 1. Every Keychain read/write primitive in `crates/lpm-vault/src/lib.rs`
//!    executes inside `broker::with_operation_scope(...)`, and
//!    `write_all_environments_unlocked` always declares
//!    `EnvironmentScope::AllProjectEnvironments`.
//! 2. Multi-environment CLI commands (`env copy`, `env diff`, `env print --all`,
//!    `env export --all`, `env check`) use scoped `lpm-vault`/`lpm-runner` APIs
//!    and never call raw Keychain/XPC primitives directly.
//! 3. `macos_keychain.rs` releases `.vault-keychain.lock` via
//!    `with_vault_lock_released` around blocking approval prompts.
//! 4. Release peer requirements in `lpm-broker-protocol` always contain
//!    `notarized` and the team ID `823S8YKMRW`, and the Unix-socket fake
//!    transport hook in `lpm-broker-client` stays strictly gated behind
//!    `test` / `acceptance-test-hooks`.

use std::path::{Path, PathBuf};

use syn::visit::{self, Visit};
use syn::{Expr, ExprCall, ItemConst, ItemFn, ItemMod, Path as SynPath};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("tests/integration sits two levels under workspace root")
        .to_path_buf()
}

fn parse_file(rel: &str) -> syn::File {
    let path = workspace_root().join(rel);
    let src = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    syn::parse_file(&src).unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()))
}

fn path_tail(path: &SynPath) -> String {
    path.segments
        .iter()
        .map(|seg| seg.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn is_cfg_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let tokens = attr
            .meta
            .require_list()
            .map(|list| list.tokens.to_string())
            .unwrap_or_default();
        tokens == "test"
    })
}

struct VaultScopeVisitor {
    file: String,
    in_fn: String,
    scope_depth: usize,
    violations: Vec<String>,
    write_all_uses_all_envs: bool,
    write_all_following_uses_all_envs: bool,
}

impl<'ast> Visit<'ast> for VaultScopeVisitor {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if is_cfg_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if is_cfg_test_attr(&node.attrs) {
            return;
        }
        let prev = std::mem::replace(&mut self.in_fn, node.sig.ident.to_string());
        visit::visit_item_fn(self, node);
        self.in_fn = prev;
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let name = path_tail(&node.path);
        if name == "with_history_store" && self.scope_depth == 0 {
            self.violations.push(format!(
                "unscoped `with_history_store!` invocation inside `{}::{}`",
                self.file, self.in_fn
            ));
        }
        visit::visit_macro(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(expr_path) = &*node.func {
            let callee = path_tail(&expr_path.path);
            if callee == "broker::with_operation_scope"
                || callee.ends_with("::with_operation_scope")
            {
                if let Some(Expr::Path(scope_path)) = node.args.iter().nth(1)
                    && path_tail(&scope_path.path).ends_with("AllProjectEnvironments")
                {
                    if self.in_fn == "write_all_environments_unlocked" {
                        self.write_all_uses_all_envs = true;
                    } else if self.in_fn == "write_all_environments_following_unlocked" {
                        self.write_all_following_uses_all_envs = true;
                    }
                }
                self.scope_depth += 1;
                for arg in &node.args {
                    self.visit_expr(arg);
                }
                self.scope_depth -= 1;
                return;
            }

            let normalized_keychain = callee.strip_prefix("crate::").unwrap_or(callee.as_str());
            let is_non_data_home_helper = matches!(
                normalized_keychain,
                "keychain::recover_project_transaction_unlocked"
                    | "keychain::any_project_protected"
                    | "keychain::has_pending_transaction_affecting_marker"
                    | "keychain::review_companion_data"
                    | "keychain::repair_companion_data"
                    | "keychain::plant_debug_companion_state"
            );
            let guarded_backend_call = (normalized_keychain.starts_with("keychain::")
                && !is_non_data_home_helper)
                || matches!(
                    callee.as_str(),
                    "read_run_environment_unlocked" | "read_all_run_environments_unlocked"
                );
            if guarded_backend_call && self.scope_depth == 0 {
                self.violations.push(format!(
                    "unscoped Keychain backend call `{callee}` inside `{}::{}`",
                    self.file, self.in_fn
                ));
            }
        }
        visit::visit_expr_call(self, node);
    }
}

#[test]
fn lpm_vault_keychain_reads_and_writes_require_explicit_environment_scope() {
    let mut visitor = VaultScopeVisitor {
        file: String::new(),
        in_fn: String::new(),
        scope_depth: 0,
        violations: Vec::new(),
        write_all_uses_all_envs: false,
        write_all_following_uses_all_envs: false,
    };
    for rel in [
        "crates/lpm-vault/src/lib.rs",
        "crates/lpm-vault/src/overrides.rs",
        "crates/lpm-vault/src/history/mod.rs",
        "crates/lpm-vault/src/history/api.rs",
    ] {
        let ast = parse_file(rel);
        visitor.file = rel.to_owned();
        visitor.visit_file(&ast);
    }

    assert!(
        visitor.violations.is_empty(),
        "found Keychain backend calls outside `broker::with_operation_scope`:\n{}",
        visitor.violations.join("\n")
    );
    assert!(
        visitor.write_all_uses_all_envs,
        "`write_all_environments_unlocked` must declare `EnvironmentScope::AllProjectEnvironments`"
    );
    assert!(
        visitor.write_all_following_uses_all_envs,
        "`write_all_environments_following_unlocked` must declare `EnvironmentScope::AllProjectEnvironments`"
    );
}

#[test]
fn multi_environment_cli_commands_route_through_scoped_vault_apis() {
    let cli_env_files = [
        "crates/lpm-cli/src/commands/env/local.rs",
        "crates/lpm-cli/src/commands/env/ci.rs",
        "crates/lpm-cli/src/commands/env/schema.rs",
        "crates/lpm-cli/src/commands/env/inventory.rs",
        "crates/lpm-cli/src/commands/env/personal_overrides.rs",
        "crates/lpm-cli/src/commands/env/push.rs",
        "crates/lpm-cli/src/commands/env/pull.rs",
        "crates/lpm-cli/src/commands/env/remote.rs",
    ];
    for rel in cli_env_files {
        let src = std::fs::read_to_string(workspace_root().join(rel)).unwrap();
        assert!(
            !src.contains("macos_keychain::") && !src.contains("xpc_connection_"),
            "{rel} must not bypass lpm-vault scoped APIs to call raw Keychain/XPC directly"
        );
    }

    let inventory_src = std::fs::read_to_string(
        workspace_root().join("crates/lpm-cli/src/commands/env/inventory.rs"),
    )
    .unwrap();
    assert!(
        inventory_src.contains("copy_environment_with_schema_secrets"),
        "env copy must use `copy_environment_with_schema_secrets`"
    );

    let local_src =
        std::fs::read_to_string(workspace_root().join("crates/lpm-cli/src/commands/env/local.rs"))
            .unwrap();
    assert!(
        local_src.contains("try_get_all_environments_with_protection_for_env(")
            && !local_src.contains("try_get_all_environments_with_protection("),
        "single-env CLI views (env get / export / list) must declare single-env scope via `try_get_all_environments_with_protection_for_env`"
    );

    struct FnPathCollector {
        paths: Vec<String>,
    }

    impl<'ast> Visit<'ast> for FnPathCollector {
        fn visit_path(&mut self, node: &'ast SynPath) {
            self.paths.push(path_tail(node));
            visit::visit_path(self, node);
        }
    }

    fn collect_fn_ast(rel: &str, name: &str) -> FnPathCollector {
        let ast = parse_file(rel);
        for item in &ast.items {
            if let syn::Item::Fn(func) = item
                && func.sig.ident == name
            {
                let mut collector = FnPathCollector { paths: Vec::new() };
                collector.visit_item_fn(func);
                return collector;
            }
        }
        panic!("expected `fn {name}` in {rel}");
    }

    struct MatchArmCheck {
        apply_ok: bool,
        exclude_ok: bool,
    }

    impl<'ast> Visit<'ast> for MatchArmCheck {
        fn visit_arm(&mut self, arm: &'ast syn::Arm) {
            if let syn::Pat::Path(pat_path) = &arm.pat {
                let pat = path_tail(&pat_path.path);
                let mut collector = FnPathCollector { paths: Vec::new() };
                collector.visit_expr(&arm.body);
                let has_refusal = collector
                    .paths
                    .iter()
                    .any(|p| p.ends_with("refuse_projected_all_environments_check"));
                if pat.ends_with("OverridePolicy::Apply")
                    && has_refusal
                    && collector
                        .paths
                        .iter()
                        .any(|p| p.ends_with("try_get_all_run_environments"))
                {
                    self.apply_ok = true;
                } else if pat.ends_with("OverridePolicy::Exclude")
                    && has_refusal
                    && collector
                        .paths
                        .iter()
                        .any(|p| p.ends_with("try_get_all_environments_with_protection"))
                {
                    self.exclude_ok = true;
                }
            }
            visit::visit_arm(self, arm);
        }
    }

    {
        let dotenv_ast = parse_file("crates/lpm-runner/src/dotenv.rs");
        let func = dotenv_ast
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(func) if func.sig.ident == "read_vault_environments_for_run" => {
                    Some(func)
                }
                _ => None,
            })
            .expect(
                "expected `fn read_vault_environments_for_run` in crates/lpm-runner/src/dotenv.rs",
            );
        let mut arm_check = MatchArmCheck {
            apply_ok: false,
            exclude_ok: false,
        };
        arm_check.visit_item_fn(func);
        assert!(
            arm_check.apply_ok && arm_check.exclude_ok,
            "`read_vault_environments_for_run` must refuse projected multi-env views in BOTH `OverridePolicy::Apply` and `OverridePolicy::Exclude` match arms"
        );
    }

    let mask_loader_ast = collect_fn_ast(
        "crates/lpm-runner/src/script/environment.rs",
        "load_project_mask_patterns",
    );
    assert!(
        mask_loader_ast
            .paths
            .iter()
            .any(|p| p.ends_with("masking_state_for_all_environments"))
            && !mask_loader_ast
                .paths
                .iter()
                .any(|p| p.ends_with("build_all_environments_pattern_set")),
        "`load_project_mask_patterns` must route all-environment masking through `masking_state_for_all_environments` so projected views fail closed"
    );

    {
        struct FieldAccessAndPathCollector {
            paths: Vec<String>,
            fields: Vec<String>,
        }
        impl<'ast> Visit<'ast> for FieldAccessAndPathCollector {
            fn visit_path(&mut self, node: &'ast SynPath) {
                self.paths.push(path_tail(node));
                visit::visit_path(self, node);
            }
            fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
                if let syn::Member::Named(ident) = &node.member {
                    self.fields.push(ident.to_string());
                }
                visit::visit_expr_field(self, node);
            }
        }

        let env_ast = parse_file("crates/lpm-runner/src/script/environment.rs");
        let func = env_ast
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(func) if func.sig.ident == "masking_state_for_all_environments" => {
                    Some(func)
                }
                _ => None,
            })
            .expect(
                "expected `fn masking_state_for_all_environments` in crates/lpm-runner/src/script/environment.rs",
            );
        let mut collector = FieldAccessAndPathCollector {
            paths: Vec::new(),
            fields: Vec::new(),
        };
        collector.visit_item_fn(func);
        assert!(
            collector.fields.iter().any(|f| f == "values_projected")
                && collector
                    .paths
                    .iter()
                    .any(|p| p.ends_with("ProjectMaskingState::FailClosed")),
            "`masking_state_for_all_environments` must check `values_projected` and fail closed via `ProjectMaskingState::FailClosed`"
        );
    }

    let excl_ast = collect_fn_ast(
        "crates/lpm-vault/src/lib.rs",
        "try_get_run_environment_excluding_overrides",
    );
    assert!(
        excl_ast
            .paths
            .iter()
            .any(|p| p.ends_with("EnvironmentScope::single")),
        "`try_get_run_environment_excluding_overrides` must declare `EnvironmentScope::single`"
    );

    let select_ast = collect_fn_ast(
        "crates/lpm-vault/src/lib.rs",
        "select_run_environment_excluding_overrides",
    );
    assert!(
        select_ast
            .paths
            .iter()
            .any(|p| p == "values_blob_projected")
            && select_ast
                .paths
                .iter()
                .any(|p| p.ends_with("DEFAULT_ENVIRONMENT"))
            && select_ast
                .paths
                .iter()
                .any(|p| p.ends_with("BrokerErrorCode::ScopeDenied")),
        "`select_run_environment_excluding_overrides` must refuse fallback to an omitted `default` under a projected values blob with `ScopeDenied`"
    );

    let run_ast = collect_fn_ast("crates/lpm-vault/src/keychain.rs", "read_for_run_from");
    assert!(
        run_ast.paths.iter().any(|p| p == "values_blob_projected")
            && run_ast
                .paths
                .iter()
                .any(|p| p.ends_with("DEFAULT_ENVIRONMENT"))
            && run_ast
                .paths
                .iter()
                .any(|p| p.ends_with("BrokerErrorCode::ScopeDenied")),
        "`keychain::read_for_run_from` must refuse fallback to an omitted `default` under a projected values blob with `ScopeDenied`"
    );

    for rel in [
        "crates/lpm-cli/src/commands/env/push.rs",
        "crates/lpm-cli/src/commands/env/remote.rs",
    ] {
        let src = std::fs::read_to_string(workspace_root().join(rel)).unwrap();
        assert!(
            src.contains("try_get_all_environments_for_vault_id"),
            "{rel} must read full project maps through the fail-closed `try_get_all_environments_for_vault_id`"
        );
        assert!(
            !src.contains("try_get_all_environments_with_protection"),
            "{rel} must not use projection-tolerant `try_get_all_environments_with_protection` for cloud push/share"
        );
    }

    let schema_src =
        std::fs::read_to_string(workspace_root().join("crates/lpm-cli/src/commands/env/schema.rs"))
            .unwrap();
    assert!(
        schema_src.contains("read_vault_environments_for_run"),
        "env check must read all environments through `read_vault_environments_for_run`"
    );
}

#[test]
fn macos_keychain_releases_vault_lock_around_blocking_approval_prompts() {
    let ast = parse_file("crates/lpm-vault/src/macos_keychain.rs");

    struct PromptLockVisitor {
        in_fn: String,
        saw_run_approving_release: bool,
        saw_forward_release: bool,
        saw_batch_read_release: bool,
    }
    impl<'ast> Visit<'ast> for PromptLockVisitor {
        fn visit_item_fn(&mut self, node: &'ast ItemFn) {
            if is_cfg_test_attr(&node.attrs) {
                return;
            }
            let prev = std::mem::replace(&mut self.in_fn, node.sig.ident.to_string());
            visit::visit_item_fn(self, node);
            self.in_fn = prev;
        }
        fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
            if is_cfg_test_attr(&node.attrs) {
                return;
            }
            let prev = std::mem::replace(&mut self.in_fn, node.sig.ident.to_string());
            visit::visit_impl_item_fn(self, node);
            self.in_fn = prev;
        }
        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if let Expr::Path(expr_path) = &*node.func {
                let callee = path_tail(&expr_path.path);
                if callee.ends_with("with_vault_lock_released") {
                    if self.in_fn == "run_approving" {
                        self.saw_run_approving_release = true;
                    } else if self.in_fn == "run_approving_or_forward" {
                        self.saw_forward_release = true;
                    } else if self.in_fn == "read_batch_with_access" {
                        self.saw_batch_read_release = true;
                    }
                }
            }
            visit::visit_expr_call(self, node);
        }
    }

    let mut visitor = PromptLockVisitor {
        in_fn: String::new(),
        saw_run_approving_release: false,
        saw_forward_release: false,
        saw_batch_read_release: false,
    };
    visitor.visit_file(&ast);
    assert!(
        visitor.saw_run_approving_release,
        "macos_keychain::run_approving must release `.vault-keychain.lock` around `approve_run`"
    );
    assert!(
        visitor.saw_forward_release,
        "macos_keychain::run_approving_or_forward must release `.vault-keychain.lock` around fallback `approve_run`"
    );
    assert!(
        visitor.saw_batch_read_release,
        "macos_keychain::read_batch_with_access must release `.vault-keychain.lock` around fallback `approve_run`"
    );
}

#[test]
fn release_peer_requirements_require_notarized_and_unix_socket_hook_is_test_only() {
    let protocol_src =
        std::fs::read_to_string(workspace_root().join("crates/lpm-broker-protocol/src/lib.rs"))
            .unwrap();
    for constant in [
        "PEER_REQUIREMENT_AGENT_RELEASE",
        "PEER_REQUIREMENT_CLI_RELEASE",
        "PEER_REQUIREMENT_VAULT_RELEASE",
    ] {
        let idx = protocol_src
            .find(constant)
            .unwrap_or_else(|| panic!("missing {constant} in lpm-broker-protocol/src/lib.rs"));
        let snippet = &protocol_src[idx..(idx + 400).min(protocol_src.len())];
        assert!(
            snippet.contains("notarized") && snippet.contains("823S8YKMRW"),
            "{constant} must pin both `notarized` and team ID `823S8YKMRW`"
        );
    }

    // Verify `ACCEPTANCE_BROKER_SOCKET_ENV` in `lpm-broker-client` has a `cfg`
    // attribute gating it strictly to `test` or `acceptance-test-hooks`.
    let client_ast = parse_file("crates/lpm-broker-client/src/lib.rs");
    let mut found_socket_const = false;
    for item in &client_ast.items {
        if let syn::Item::Const(ItemConst { ident, attrs, .. }) = item
            && ident == "ACCEPTANCE_BROKER_SOCKET_ENV"
        {
            found_socket_const = true;
            let cfg_tokens: String = attrs
                .iter()
                .filter(|attr| attr.path().is_ident("cfg"))
                .filter_map(|attr| attr.meta.require_list().ok())
                .map(|list| list.tokens.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                cfg_tokens.contains("acceptance-test-hooks") && cfg_tokens.contains("test"),
                "ACCEPTANCE_BROKER_SOCKET_ENV must be strictly gated behind test/acceptance-test-hooks, got: {cfg_tokens}"
            );
        }
    }
    assert!(
        found_socket_const,
        "expected ACCEPTANCE_BROKER_SOCKET_ENV const in lpm-broker-client/src/lib.rs"
    );
}
